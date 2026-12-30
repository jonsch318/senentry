//! Assuan pinentry server loop, session state, and frontend trait.

use std::io::{self, BufRead, Write};
use zeroize::Zeroize;

use crate::codec::{MAX_ASSUAN_LINE, percent_decode, percent_encode_str, strip_mnemonic};
use crate::context::{CallerInfo, ContextInput, ParsedContext, parse_context};
use crate::error::{
    GPG_ERR_ASS_UNKNOWN_CMD, GPG_ERR_CANCELED, GPG_ERR_INV_VALUE, GPG_ERR_NOT_CONFIRMED,
    GPG_ERR_TIMEOUT,
};
use crate::secret::{SecureString, estimate_passphrase_quality};

/// Identity metadata advertised by the Assuan server in its initial greeting
/// and `GETINFO version` / `GETINFO flavor` responses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerInfo {
    /// Text sent after `OK ` on connection startup.
    pub greeting: String,
    /// Value returned for `GETINFO version`.
    pub version: String,
    /// Value returned for `GETINFO flavor` (e.g. `"senentry-gtk4"`).
    pub flavor: String,
}

impl ServerInfo {
    /// Creates server identity metadata with a standard greeting banner
    /// (`"Pleased to meet you, <name> <version>"`).
    pub fn new(
        name: impl AsRef<str>,
        version: impl Into<String>,
        flavor: impl Into<String>,
    ) -> Self {
        let version = version.into();
        let greeting = format!("Pleased to meet you, {} {}", name.as_ref(), version);
        Self {
            greeting,
            version,
            flavor: flavor.into(),
        }
    }
}

impl Default for ServerInfo {
    fn default() -> Self {
        Self::new(
            env!("CARGO_PKG_NAME"),
            env!("CARGO_PKG_VERSION"),
            env!("CARGO_PKG_NAME"),
        )
    }
}

/// Request passed to the frontend for `GETPIN`.
#[derive(Debug, Clone)]
pub struct PinRequest {
    pub context: ParsedContext,
    pub prompt: Option<String>,
    pub error: Option<String>,
    pub ok_label: String,
    pub cancel_label: String,
    pub repeat_prompt: Option<String>,
    pub repeat_error: Option<String>,
    pub quality_bar_label: Option<String>,
    pub quality_bar_tooltip: Option<String>,
    pub timeout_secs: u32,
}

/// Outcome of a `GETPIN` dialog.
#[derive(Debug)]
pub enum PinResult {
    Entered {
        secret: SecureString,
        repeated: bool,
    },
    Canceled,
    Timeout,
}

/// Request passed to the frontend for `CONFIRM`.
#[derive(Debug, Clone)]
pub struct ConfirmRequest {
    pub context: ParsedContext,
    pub ok_label: String,
    pub cancel_label: Option<String>,
    pub not_ok_label: Option<String>,
    pub one_button: bool,
    pub timeout_secs: u32,
}

/// Request passed to the frontend for `MESSAGE`.
#[derive(Debug, Clone)]
pub struct MessageRequest {
    pub context: ParsedContext,
    pub ok_label: String,
    pub timeout_secs: u32,
}

/// Outcome of a `CONFIRM` or `MESSAGE` dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfirmResult {
    Confirmed,
    NotConfirmed,
    Canceled,
    Timeout,
}

/// Frontend trait implemented by GUI, TTY, or mock pinentry backends.
pub trait PinentryFrontend {
    fn get_pin(
        &mut self,
        req: &PinRequest,
        ttyname: Option<&str>,
        quality_cb: Option<&mut dyn FnMut(&str) -> i32>,
    ) -> PinResult;

    fn confirm(&mut self, req: &ConfirmRequest, ttyname: Option<&str>) -> ConfirmResult;

    fn message(&mut self, req: &MessageRequest, ttyname: Option<&str>) -> ConfirmResult;
}

/// Persistent + per-dialog state maintained across an Assuan session.
#[derive(Debug, Default)]
pub struct SessionState {
    // Persistent options (survive RESET)
    pub ttyname: Option<String>,
    pub ttytype: Option<String>,
    pub lc_ctype: Option<String>,
    pub lc_messages: Option<String>,
    pub display: Option<String>,
    pub default_ok: Option<String>,
    pub default_cancel: Option<String>,
    pub default_yes: Option<String>,
    pub default_no: Option<String>,
    pub default_prompt: Option<String>,
    pub owner: Option<CallerInfo>,
    pub grab: bool,
    pub allow_external_password_cache: bool,
    pub default_timeout: u32,

    // Per-dialog fields (cleared by RESET)
    pub title: Option<String>,
    pub description: Option<String>,
    pub prompt: Option<String>,
    pub error: Option<String>,
    pub ok: Option<String>,
    pub cancel: Option<String>,
    pub not_ok: Option<String>,
    pub keyinfo: Option<String>,
    pub repeat_prompt: Option<String>,
    pub repeat_error: Option<String>,
    pub quality_bar: Option<String>,
    pub quality_bar_tooltip: Option<String>,
    pub timeout: Option<u32>,
}

impl SessionState {
    pub fn new() -> Self {
        Self {
            grab: true,
            ..Default::default()
        }
    }

    /// Resets per-dialog state (`RESET` command), preserving session options.
    pub fn reset_dialog(&mut self) {
        self.title = None;
        self.description = None;
        self.prompt = None;
        self.error = None;
        self.ok = None;
        self.cancel = None;
        self.not_ok = None;
        self.keyinfo = None;
        self.repeat_prompt = None;
        self.repeat_error = None;
        self.quality_bar = None;
        self.quality_bar_tooltip = None;
        self.timeout = None;
    }

    /// Clears transient one-shot fields after a dialog completes, matching
    /// official GnuPG `pinentry.c` semantics.
    fn clear_after_dialog(&mut self) {
        self.error = None;
        self.repeat_prompt = None;
        self.repeat_error = None;
        self.quality_bar = None;
        self.quality_bar_tooltip = None;
        self.not_ok = None;
    }

    fn effective_timeout(&self) -> u32 {
        self.timeout.unwrap_or(self.default_timeout)
    }

    fn effective_ok(&self, fallback: &str) -> String {
        strip_mnemonic(
            self.ok
                .as_deref()
                .or(self.default_ok.as_deref())
                .unwrap_or(fallback),
        )
    }

    fn effective_cancel(&self) -> String {
        strip_mnemonic(
            self.cancel
                .as_deref()
                .or(self.default_cancel.as_deref())
                .unwrap_or("Cancel"),
        )
    }
}

/// Convenience wrapper that runs [`run_server`] over locked `stdin` and `stdout`.
pub fn run_stdio<F: PinentryFrontend>(
    info: &ServerInfo,
    state: SessionState,
    frontend: &mut F,
) -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    run_server(stdin.lock(), stdout.lock(), info, state, frontend)
}

/// Runs the Assuan server loop reading from `reader` and writing to `writer`.
pub fn run_server<R, W, F>(
    mut reader: R,
    mut writer: W,
    info: &ServerInfo,
    mut state: SessionState,
    frontend: &mut F,
) -> io::Result<()>
where
    R: BufRead,
    W: Write,
    F: PinentryFrontend,
{
    writeln!(writer, "OK {}", info.greeting)?;
    writer.flush()?;

    let mut raw_line = String::new();
    loop {
        raw_line.clear();
        let bytes_read = reader.read_line(&mut raw_line)?;
        if bytes_read == 0 {
            break;
        }

        // Enforce Assuan line length limit.
        if raw_line.len() > MAX_ASSUAN_LINE + 2 {
            writeln!(writer, "ERR {GPG_ERR_INV_VALUE} Line too long <Pinentry>")?;
            writer.flush()?;
            continue;
        }

        let line = raw_line.trim_end_matches(&['\r', '\n'][..]);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        let (cmd_raw, arg_raw) = match line.split_once(' ') {
            Some((c, a)) => (c, a),
            None => (line, ""),
        };
        let cmd = cmd_raw.to_ascii_uppercase();

        match cmd.as_str() {
            "NOP" => {
                writeln!(writer, "OK")?;
            }
            "BYE" => {
                writeln!(writer, "OK closing connection")?;
                writer.flush()?;
                break;
            }
            "RESET" => {
                state.reset_dialog();
                writeln!(writer, "OK")?;
            }
            "SETDESC" => {
                state.description = Some(percent_decode(arg_raw));
                writeln!(writer, "OK")?;
            }
            "SETPROMPT" => {
                state.prompt = Some(percent_decode(arg_raw));
                writeln!(writer, "OK")?;
            }
            "SETTITLE" => {
                state.title = Some(percent_decode(arg_raw));
                writeln!(writer, "OK")?;
            }
            "SETERROR" => {
                let decoded = percent_decode(arg_raw);
                state.error = if decoded.is_empty() {
                    None
                } else {
                    Some(decoded)
                };
                writeln!(writer, "OK")?;
            }
            "SETOK" => {
                state.ok = Some(percent_decode(arg_raw));
                writeln!(writer, "OK")?;
            }
            "SETCANCEL" => {
                state.cancel = Some(percent_decode(arg_raw));
                writeln!(writer, "OK")?;
            }
            "SETNOTOK" => {
                state.not_ok = Some(percent_decode(arg_raw));
                writeln!(writer, "OK")?;
            }
            "SETKEYINFO" => {
                let decoded = percent_decode(arg_raw);
                if decoded == "--clear" || decoded.is_empty() {
                    state.keyinfo = None;
                } else {
                    state.keyinfo = Some(decoded);
                }
                writeln!(writer, "OK")?;
            }
            "SETREPEAT" => {
                let decoded = percent_decode(arg_raw);
                state.repeat_prompt = Some(if decoded.is_empty() {
                    "Repeat:".to_string()
                } else {
                    decoded
                });
                writeln!(writer, "OK")?;
            }
            "SETREPEATERROR" => {
                state.repeat_error = Some(percent_decode(arg_raw));
                writeln!(writer, "OK")?;
            }
            "SETQUALITYBAR" => {
                let decoded = percent_decode(arg_raw);
                state.quality_bar = Some(if decoded.is_empty() {
                    "Quality".to_string()
                } else {
                    decoded
                });
                writeln!(writer, "OK")?;
            }
            "SETQUALITYBAR_TT" => {
                state.quality_bar_tooltip = Some(percent_decode(arg_raw));
                writeln!(writer, "OK")?;
            }
            "SETGENPIN" | "SETGENPIN_TT" => {
                // Accepted for protocol compatibility.
                writeln!(writer, "OK")?;
            }
            "SETTIMEOUT" => match arg_raw.trim().parse::<u32>() {
                Ok(secs) => {
                    state.timeout = Some(secs);
                    writeln!(writer, "OK")?;
                }
                Err(_) => {
                    writeln!(writer, "ERR {GPG_ERR_INV_VALUE} Invalid timeout <Pinentry>")?;
                }
            },
            "OPTION" => {
                handle_option(&mut state, arg_raw);
                writeln!(writer, "OK")?;
            }
            "GETINFO" => {
                handle_getinfo(&state, info, arg_raw, &mut writer)?;
            }
            "CLEARPASSPHRASE" => {
                writeln!(writer, "OK")?;
            }
            "GETPIN" => {
                let prompt = state
                    .prompt
                    .clone()
                    .or_else(|| state.default_prompt.clone())
                    .map(|p| strip_mnemonic(&p));

                let context = parse_context(&ContextInput {
                    title: state.title.as_deref(),
                    description: state.description.as_deref(),
                    prompt: prompt.as_deref(),
                    error: state.error.as_deref(),
                    keyinfo: state.keyinfo.as_deref(),
                    owner: state.owner.as_ref(),
                    is_confirm: false,
                    is_message: false,
                });

                let req = PinRequest {
                    context,
                    prompt,
                    error: state.error.clone(),
                    ok_label: state.effective_ok("Unlock"),
                    cancel_label: state.effective_cancel(),
                    repeat_prompt: state.repeat_prompt.as_deref().map(strip_mnemonic),
                    repeat_error: state.repeat_error.clone(),
                    quality_bar_label: state.quality_bar.clone(),
                    quality_bar_tooltip: state.quality_bar_tooltip.clone(),
                    timeout_secs: state.effective_timeout(),
                };

                let result = if state.quality_bar.is_some() {
                    let mut quality_cb =
                        |candidate: &str| inquire_quality(&mut reader, &mut writer, candidate);
                    frontend.get_pin(&req, state.ttyname.as_deref(), Some(&mut quality_cb))
                } else {
                    frontend.get_pin(&req, state.ttyname.as_deref(), None)
                };

                state.clear_after_dialog();

                match result {
                    PinResult::Entered { secret, repeated } => {
                        if repeated {
                            writeln!(writer, "S PIN_REPEATED")?;
                        }
                        if !secret.is_empty() {
                            send_secret_data(&mut writer, secret.as_str())?;
                        }
                        writeln!(writer, "OK")?;
                    }
                    PinResult::Canceled => {
                        writeln!(
                            writer,
                            "ERR {GPG_ERR_CANCELED} Operation cancelled <Pinentry>"
                        )?;
                    }
                    PinResult::Timeout => {
                        writeln!(writer, "ERR {GPG_ERR_TIMEOUT} Timeout <Pinentry>")?;
                    }
                }
            }
            "CONFIRM" => {
                let one_button = arg_raw.split_whitespace().any(|t| t == "--one-button");
                let context = parse_context(&ContextInput {
                    title: state.title.as_deref(),
                    description: state.description.as_deref(),
                    prompt: None,
                    error: state.error.as_deref(),
                    keyinfo: state.keyinfo.as_deref(),
                    owner: state.owner.as_ref(),
                    is_confirm: true,
                    is_message: false,
                });

                let ok_fallback = if one_button {
                    "OK"
                } else {
                    state.default_yes.as_deref().unwrap_or("Confirm")
                };

                let req = ConfirmRequest {
                    context,
                    ok_label: state.effective_ok(ok_fallback),
                    cancel_label: if one_button {
                        None
                    } else {
                        Some(state.effective_cancel())
                    },
                    not_ok_label: if one_button {
                        None
                    } else {
                        state.not_ok.as_deref().map(strip_mnemonic)
                    },
                    one_button,
                    timeout_secs: state.effective_timeout(),
                };

                let result = frontend.confirm(&req, state.ttyname.as_deref());
                state.clear_after_dialog();
                write_confirm_result(&mut writer, result)?;
            }
            "MESSAGE" => {
                let context = parse_context(&ContextInput {
                    title: state.title.as_deref(),
                    description: state.description.as_deref(),
                    prompt: None,
                    error: state.error.as_deref(),
                    keyinfo: state.keyinfo.as_deref(),
                    owner: state.owner.as_ref(),
                    is_confirm: false,
                    is_message: true,
                });

                let req = MessageRequest {
                    context,
                    ok_label: state.effective_ok("OK"),
                    timeout_secs: state.effective_timeout(),
                };

                let result = frontend.message(&req, state.ttyname.as_deref());
                state.clear_after_dialog();
                write_confirm_result(&mut writer, result)?;
            }
            _ => {
                writeln!(
                    writer,
                    "ERR {GPG_ERR_ASS_UNKNOWN_CMD} Unknown IPC command <Pinentry>"
                )?;
            }
        }

        writer.flush()?;
    }

    Ok(())
}

fn write_confirm_result<W: Write>(writer: &mut W, result: ConfirmResult) -> io::Result<()> {
    match result {
        ConfirmResult::Confirmed => writeln!(writer, "OK"),
        ConfirmResult::NotConfirmed => {
            writeln!(
                writer,
                "ERR {GPG_ERR_NOT_CONFIRMED} Not confirmed <Pinentry>"
            )
        }
        ConfirmResult::Canceled => {
            writeln!(
                writer,
                "ERR {GPG_ERR_CANCELED} Operation cancelled <Pinentry>"
            )
        }
        ConfirmResult::Timeout => {
            writeln!(writer, "ERR {GPG_ERR_TIMEOUT} Timeout <Pinentry>")
        }
    }
}

/// Sends a secret via Assuan `D <data>` lines (chunked under 900 bytes per line)
/// and immediately zeroizes the encoded buffer afterwards.
fn send_secret_data<W: Write>(writer: &mut W, secret: &str) -> io::Result<()> {
    let mut encoded = percent_encode_str(secret);
    let bytes = encoded.as_bytes();
    let mut start = 0;
    while start < bytes.len() {
        let mut end = (start + 900).min(bytes.len());
        while end < bytes.len() && !encoded.is_char_boundary(end) {
            end -= 1;
        }
        // Avoid splitting a `%XX` escape sequence across lines.
        if end < bytes.len() {
            if bytes.get(end.saturating_sub(1)) == Some(&b'%') {
                end -= 1;
            } else if bytes.get(end.saturating_sub(2)) == Some(&b'%') {
                end -= 2;
            }
        }
        writeln!(writer, "D {}", &encoded[start..end])?;
        start = end;
    }
    encoded.zeroize();
    Ok(())
}

/// Queries `gpg-agent` for passphrase quality using Assuan `INQUIRE QUALITY`.
fn inquire_quality<R: BufRead, W: Write>(reader: &mut R, writer: &mut W, candidate: &str) -> i32 {
    let mut encoded = percent_encode_str(candidate);
    let max_arg = MAX_ASSUAN_LINE - "INQUIRE QUALITY ".len();
    let slice = if encoded.len() > max_arg {
        let bytes = encoded.as_bytes();
        let mut end = max_arg;
        while end > 0 && !encoded.is_char_boundary(end) {
            end -= 1;
        }
        if bytes.get(end.saturating_sub(1)) == Some(&b'%') {
            end -= 1;
        } else if bytes.get(end.saturating_sub(2)) == Some(&b'%') {
            end -= 2;
        }
        &encoded[..end]
    } else {
        encoded.as_str()
    };
    let write_res = writeln!(writer, "INQUIRE QUALITY {slice}").and_then(|()| writer.flush());
    encoded.zeroize();

    if write_res.is_err() {
        return estimate_passphrase_quality(candidate);
    }

    let mut line = String::new();
    let mut score: Option<i32> = None;
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {
                let trimmed = line.trim();
                if let Some(rest) = trimmed.strip_prefix("D ") {
                    if let Ok(parsed) = rest.trim().parse::<i32>() {
                        score = Some(parsed.clamp(-100, 100));
                    }
                } else if trimmed == "END" || trimmed == "CAN" || trimmed.starts_with("ERR") {
                    break;
                }
            }
        }
    }

    score.unwrap_or_else(|| estimate_passphrase_quality(candidate))
}

fn handle_option(state: &mut SessionState, arg: &str) {
    let trimmed = arg.trim();
    let (name, val) = match trimmed.split_once('=') {
        Some((k, v)) => (k.trim(), Some(percent_decode(v.trim()))),
        None => (trimmed, None),
    };

    match name {
        "grab" => state.grab = true,
        "no-grab" => state.grab = false,
        "ttyname" => state.ttyname = val,
        "ttytype" => state.ttytype = val,
        "lc-ctype" => state.lc_ctype = val,
        "lc-messages" => state.lc_messages = val,
        "display" => state.display = val,
        "default-ok" => state.default_ok = val,
        "default-cancel" => state.default_cancel = val,
        "default-yes" => state.default_yes = val,
        "default-no" => state.default_no = val,
        "default-prompt" => state.default_prompt = val,
        "allow-external-password-cache" => state.allow_external_password_cache = true,
        "owner" => {
            state.owner = val.as_deref().and_then(CallerInfo::from_owner_option);
        }
        _ => {
            // Unknown/optional pinentry options (e.g. default-pwmngr, touch-file,
            // invisible-char, formatted-passphrase) are acknowledged with OK.
        }
    }
}

fn handle_getinfo<W: Write>(
    state: &SessionState,
    info: &ServerInfo,
    arg: &str,
    writer: &mut W,
) -> io::Result<()> {
    match arg.trim() {
        "pid" => {
            writeln!(writer, "D {}", std::process::id())?;
            writeln!(writer, "OK")
        }
        "version" => {
            writeln!(writer, "D {}", info.version)?;
            writeln!(writer, "OK")
        }
        "flavor" => {
            writeln!(writer, "D {}", info.flavor)?;
            writeln!(writer, "OK")
        }
        "ttyinfo" => {
            let tty = state.ttyname.as_deref().unwrap_or("-");
            let ttype = state.ttytype.as_deref().unwrap_or("-");
            let disp = state.display.as_deref().unwrap_or("-");
            let lc = state.lc_ctype.as_deref().unwrap_or("-");
            writeln!(writer, "D {tty} {ttype} {disp} {lc}")?;
            writeln!(writer, "OK")
        }
        _ => writeln!(writer, "ERR {GPG_ERR_INV_VALUE} Unknown GETINFO <Pinentry>"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    struct MockFrontend {
        pin_response: Option<(&'static str, bool)>,
        confirm_response: ConfirmResult,
        last_pin_req: Option<PinRequest>,
    }

    impl PinentryFrontend for MockFrontend {
        fn get_pin(
            &mut self,
            req: &PinRequest,
            _ttyname: Option<&str>,
            _quality_cb: Option<&mut dyn FnMut(&str) -> i32>,
        ) -> PinResult {
            self.last_pin_req = Some(req.clone());
            match self.pin_response {
                Some((s, repeated)) => PinResult::Entered {
                    secret: SecureString::from_string(s.to_string()),
                    repeated,
                },
                None => PinResult::Canceled,
            }
        }

        fn confirm(&mut self, _req: &ConfirmRequest, _ttyname: Option<&str>) -> ConfirmResult {
            self.confirm_response
        }

        fn message(&mut self, _req: &MessageRequest, _ttyname: Option<&str>) -> ConfirmResult {
            ConfirmResult::Confirmed
        }
    }

    #[test]
    fn assuan_getpin_yubikey_session() {
        let script = "\
OPTION ttyname=/dev/pts/1\n\
SETDESC Please unlock the card%0A%0ANumber: 0006 12345678%0AHolder: Senentry\n\
SETPROMPT PIN:\n\
SETOK _Unlock\n\
GETPIN\n\
BYE\n";

        let mut out = Vec::new();
        let mut mock = MockFrontend {
            pin_response: Some(("123456", false)),
            confirm_response: ConfirmResult::Confirmed,
            last_pin_req: None,
        };
        let info = ServerInfo::new("test-pinentry", "1.2.3", "test-flavor");

        run_server(
            Cursor::new(script),
            &mut out,
            &info,
            SessionState::new(),
            &mut mock,
        )
        .unwrap();
        let response = String::from_utf8(out).unwrap();
        assert!(response.starts_with("OK Pleased to meet you, test-pinentry 1.2.3\n"));
        assert!(response.contains("D 123456\nOK\n"));
        assert!(response.contains("OK closing connection\n"));

        let req = mock.last_pin_req.expect("GETPIN should have been invoked");
        assert_eq!(req.ok_label, "Unlock");
        assert!(req.context.is_pin);
    }

    #[test]
    fn assuan_getpin_cancel_returns_gpg_err_canceled() {
        let script = "GETPIN\nBYE\n";
        let mut out = Vec::new();
        let mut mock = MockFrontend {
            pin_response: None,
            confirm_response: ConfirmResult::Canceled,
            last_pin_req: None,
        };

        run_server(
            Cursor::new(script),
            &mut out,
            &ServerInfo::default(),
            SessionState::new(),
            &mut mock,
        )
        .unwrap();
        let response = String::from_utf8(out).unwrap();
        assert!(response.contains("ERR 83886179 Operation cancelled <Pinentry>"));
    }

    #[test]
    fn assuan_getpin_repeat_sends_pin_repeated() {
        let script = "SETREPEAT Confirm PIN:\nGETPIN\nBYE\n";
        let mut out = Vec::new();
        let mut mock = MockFrontend {
            pin_response: Some(("new%pin", true)),
            confirm_response: ConfirmResult::Confirmed,
            last_pin_req: None,
        };

        run_server(
            Cursor::new(script),
            &mut out,
            &ServerInfo::default(),
            SessionState::new(),
            &mut mock,
        )
        .unwrap();
        let response = String::from_utf8(out).unwrap();
        assert!(response.contains("S PIN_REPEATED\nD new%25pin\nOK\n"));
    }

    #[test]
    fn assuan_confirm_not_confirmed_and_getinfo() {
        let script = "GETINFO flavor\nGETINFO version\nSETNOTOK _Deny\nCONFIRM\nBYE\n";
        let mut out = Vec::new();
        let mut mock = MockFrontend {
            pin_response: None,
            confirm_response: ConfirmResult::NotConfirmed,
            last_pin_req: None,
        };
        let info = ServerInfo::new("senentry", "0.1.0", "senentry-gtk4");

        run_server(
            Cursor::new(script),
            &mut out,
            &info,
            SessionState::new(),
            &mut mock,
        )
        .unwrap();
        let response = String::from_utf8(out).unwrap();
        assert!(response.contains("D senentry-gtk4\nOK\n"));
        assert!(response.contains("D 0.1.0\nOK\n"));
        assert!(response.contains("ERR 83886194 Not confirmed <Pinentry>"));
    }
}
