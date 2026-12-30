use std::fs::OpenOptions;
use std::io::{self, BufRead, BufReader, Write};
use std::os::fd::AsRawFd;

use crate::assuan::{ConfirmRequest, ConfirmResult, MessageRequest, PinRequest, PinResult};
use crate::security::SecureString;

/// RAII guard that disables terminal echo (`ECHO`) and guarantees restoration
/// when dropped.
struct EchoGuard {
    fd: i32,
    original: libc::termios,
}

impl EchoGuard {
    fn disable_echo(fd: i32) -> io::Result<Self> {
        let mut termios = std::mem::MaybeUninit::<libc::termios>::zeroed();
        // SAFETY: Valid fd and termios pointer.
        if unsafe { libc::tcgetattr(fd, termios.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: Initialized by tcgetattr above.
        let original = unsafe { termios.assume_init() };
        let mut modified = original;
        modified.c_lflag &= !libc::ECHO;
        // SAFETY: Valid fd and termios struct.
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &modified) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { fd, original })
    }
}

impl Drop for EchoGuard {
    fn drop(&mut self) {
        // SAFETY: Restores the original termios settings for this fd.
        unsafe {
            libc::tcsetattr(self.fd, libc::TCSANOW, &self.original);
        }
    }
}

fn open_tty(ttyname: Option<&str>) -> io::Result<(std::fs::File, std::fs::File)> {
    let path = ttyname.filter(|s| !s.is_empty()).unwrap_or("/dev/tty");
    let reader = OpenOptions::new().read(true).open(path)?;
    let writer = OpenOptions::new().write(true).open(path)?;
    Ok((reader, writer))
}

fn read_secret_line(
    reader: &mut BufReader<std::fs::File>,
    writer: &mut std::fs::File,
    prompt: &str,
) -> io::Result<Option<SecureString>> {
    write!(writer, "{prompt} ")?;
    writer.flush()?;

    let _guard = EchoGuard::disable_echo(reader.get_ref().as_raw_fd())?;
    let mut buf = String::new();
    let n = reader.read_line(&mut buf)?;
    drop(_guard);
    writeln!(writer)?;
    writer.flush()?;

    if n == 0 {
        return Ok(None);
    }
    while buf.ends_with('\n') || buf.ends_with('\r') {
        buf.pop();
    }
    Ok(Some(SecureString::from_string(buf)))
}

/// Terminal fallback for `GETPIN` when no Wayland/X11 display is available.
pub fn tty_get_pin(req: &PinRequest, ttyname: Option<&str>) -> PinResult {
    crate::security::harden_dumpable();
    let Ok((r_file, mut w_file)) = open_tty(ttyname) else {
        return PinResult::Canceled;
    };
    let mut reader = BufReader::new(r_file);

    let _ = writeln!(w_file, "\n\x1b[1m{}\x1b[0m", req.context.headline);
    let _ = writeln!(w_file, "{}", req.context.explanation);
    for field in &req.context.primary_fields {
        let _ = writeln!(w_file, "  {}: {}", field.label, field.value);
    }
    if let Some(err) = &req.error {
        let _ = writeln!(w_file, "\x1b[31m! {err}\x1b[0m");
    }

    let prompt = req.prompt.as_deref().unwrap_or("PIN:");
    let first = match read_secret_line(&mut reader, &mut w_file, prompt) {
        Ok(Some(s)) => s,
        _ => return PinResult::Canceled,
    };

    if let Some(repeat_prompt) = &req.repeat_prompt {
        let second = match read_secret_line(&mut reader, &mut w_file, repeat_prompt) {
            Ok(Some(s)) => s,
            _ => return PinResult::Canceled,
        };
        if !first.ct_eq(&second) {
            let msg = req
                .repeat_error
                .as_deref()
                .unwrap_or("Passphrases do not match.");
            let _ = writeln!(w_file, "\x1b[31m! {msg}\x1b[0m");
            return PinResult::Canceled;
        }
        return PinResult::Entered {
            secret: first,
            repeated: true,
        };
    }

    PinResult::Entered {
        secret: first,
        repeated: false,
    }
}

/// Terminal fallback for `CONFIRM` when no graphical display is available.
pub fn tty_confirm(req: &ConfirmRequest, ttyname: Option<&str>) -> ConfirmResult {
    let Ok((r_file, mut w_file)) = open_tty(ttyname) else {
        return ConfirmResult::Canceled;
    };
    let mut reader = BufReader::new(r_file);

    let _ = writeln!(w_file, "\n\x1b[1m{}\x1b[0m", req.context.headline);
    let _ = writeln!(w_file, "{}", req.context.explanation);
    for field in &req.context.primary_fields {
        let _ = writeln!(w_file, "  {}: {}", field.label, field.value);
    }

    if req.one_button {
        let _ = write!(w_file, "Press Enter to continue... ");
        let _ = w_file.flush();
        let mut line = String::new();
        return match reader.read_line(&mut line) {
            Ok(0) | Err(_) => ConfirmResult::Canceled,
            Ok(_) => ConfirmResult::Confirmed,
        };
    }

    let prompt = if req.not_ok_label.is_some() {
        "[y]es / [n]o / [c]ancel: "
    } else {
        "[y]es / [n]o: "
    };
    let _ = write!(w_file, "{prompt}");
    let _ = w_file.flush();

    let mut line = String::new();
    if reader.read_line(&mut line).unwrap_or(0) == 0 {
        return ConfirmResult::Canceled;
    }
    match line.trim().to_ascii_lowercase().as_str() {
        "y" | "yes" => ConfirmResult::Confirmed,
        "n" | "no" if req.not_ok_label.is_some() => ConfirmResult::NotConfirmed,
        _ => ConfirmResult::Canceled,
    }
}

/// Terminal fallback for `MESSAGE`.
pub fn tty_message(req: &MessageRequest, ttyname: Option<&str>) -> ConfirmResult {
    let confirm_req = ConfirmRequest {
        context: req.context.clone(),
        ok_label: req.ok_label.clone(),
        cancel_label: None,
        not_ok_label: None,
        one_button: true,
        timeout_secs: req.timeout_secs,
    };
    tty_confirm(&confirm_req, ttyname)
}
