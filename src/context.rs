use std::fs;
use std::path::Path;

/// The kind of cryptographic operation being requested by `gpg-agent`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationKind {
    Smartcard,
    SshKey,
    OpenPgpKey,
    Confirm,
    Message,
    Generic,
}

impl OperationKind {
    /// Ordered list of standard freedesktop/Adwaita symbolic icon candidates.
    /// The UI picks the first one available in the active `gtk4::IconTheme`.
    pub fn icon_candidates(self) -> &'static [&'static str] {
        match self {
            Self::Smartcard => &[
                "auth-smartcard-symbolic",
                "security-high-symbolic",
                "dialog-password-symbolic",
            ],
            Self::SshKey => &[
                "utilities-terminal-symbolic",
                "channel-secure-symbolic",
                "dialog-password-symbolic",
            ],
            Self::OpenPgpKey => &[
                "dialog-password-symbolic",
                "channel-secure-symbolic",
                "security-high-symbolic",
            ],
            Self::Confirm => &["dialog-question-symbolic", "security-high-symbolic"],
            Self::Message => &["dialog-information-symbolic", "security-high-symbolic"],
            Self::Generic => &["channel-secure-symbolic", "dialog-password-symbolic"],
        }
    }
}

/// Information about the local process that initiated the GPG/SSH request,
/// derived from `OPTION owner=<pid>/<uid>/<hostname>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallerInfo {
    pub pid: u32,
    pub uid: u32,
    pub hostname: String,
    pub process_name: Option<String>,
    pub command_summary: Option<String>,
}

impl CallerInfo {
    /// Parses `OPTION owner=<pid>/<uid>/<hostname>` and safely inspects
    /// `/proc/<pid>` to identify the requesting application.
    pub fn from_owner_option(raw: &str) -> Option<Self> {
        let mut parts = raw.trim().splitn(3, '/');
        let pid: u32 = parts.next()?.parse().ok()?;
        let uid: u32 = parts.next()?.parse().ok()?;
        let hostname = parts.next().unwrap_or("localhost").to_string();

        let (process_name, command_summary) = inspect_process(pid);

        Some(Self {
            pid,
            uid,
            hostname,
            process_name,
            command_summary,
        })
    }

    /// Short, friendly application name (e.g. "git", "ssh", "gpg") if known.
    pub fn friendly_app_name(&self) -> Option<&str> {
        self.process_name.as_deref().filter(|name| {
            // Avoid showing "senentry" itself during demo runs as if it were a remote caller.
            !name.is_empty() && *name != "senentry"
        })
    }

    /// Full one-line process summary for the technical Details section.
    pub fn display_string(&self) -> String {
        match (&self.process_name, &self.command_summary) {
            (Some(name), Some(cmd)) if cmd != name => format!("{name} ({cmd}, PID {})", self.pid),
            (Some(name), _) => format!("{name} (PID {})", self.pid),
            (None, _) => format!("PID {} ({})", self.pid, self.hostname),
        }
    }
}

fn inspect_process(pid: u32) -> (Option<String>, Option<String>) {
    let proc_dir = format!("/proc/{pid}");
    if !Path::new(&proc_dir).exists() {
        return (None, None);
    }

    let comm = fs::read_to_string(format!("{proc_dir}/comm"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let cmdline = fs::read(format!("{proc_dir}/cmdline"))
        .ok()
        .and_then(|bytes| {
            let args: Vec<String> = bytes
                .split(|&b| b == 0)
                .filter(|part| !part.is_empty())
                .take(4)
                .map(|part| String::from_utf8_lossy(part).into_owned())
                .collect();
            if args.is_empty() {
                return None;
            }
            let mut formatted = Vec::with_capacity(args.len());
            for (i, arg) in args.into_iter().enumerate() {
                if i == 0 {
                    let base = Path::new(&arg)
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or(&arg);
                    formatted.push(base.to_string());
                } else {
                    formatted.push(arg);
                }
            }
            let joined = formatted.join(" ");
            if joined.len() > 48 {
                Some(format!("{}…", &joined[..47]))
            } else {
                Some(joined)
            }
        });

    (comm, cmdline)
}

/// A single structured row in the metadata card or details section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataField {
    pub label: String,
    pub value: String,
    pub monospace: bool,
}

/// Structured view model parsed from raw Assuan pinentry parameters.
#[derive(Debug, Clone)]
pub struct ParsedContext {
    pub kind: OperationKind,
    pub headline: String,
    /// Clear, plain-language explanation of what is happening and why.
    pub explanation: String,
    /// Essential 1–2 rows shown by default so the dialog stays calm and scannable.
    pub primary_fields: Vec<MetadataField>,
    /// Technical/secondary metadata tucked inside the collapsed "Details" expander.
    pub detail_fields: Vec<MetadataField>,
    /// Verbatim `SETDESC` from `gpg-agent`, kept available inside "Details".
    pub raw_description: Option<String>,
    pub is_pin: bool,
    pub tries_remaining: Option<u32>,
}

/// Input bundle passed to the context parser.
#[derive(Debug, Default)]
pub struct ContextInput<'a> {
    pub title: Option<&'a str>,
    pub description: Option<&'a str>,
    pub prompt: Option<&'a str>,
    pub error: Option<&'a str>,
    pub keyinfo: Option<&'a str>,
    pub owner: Option<&'a CallerInfo>,
    pub is_confirm: bool,
    pub is_message: bool,
}

/// Parses `gpg-agent`'s raw `SETDESC`, `SETKEYINFO`, `SETPROMPT`, `SETERROR`,
/// and `OPTION owner` into a clean, structured view model for the UI.
pub fn parse_context(input: &ContextInput<'_>) -> ParsedContext {
    let desc = input.description.unwrap_or("").trim();
    let prompt = input.prompt.unwrap_or("").trim();
    let keyinfo = input.keyinfo.unwrap_or("").trim();

    let mut primary_fields: Vec<MetadataField> = Vec::new();
    let mut detail_fields: Vec<MetadataField> = Vec::new();

    // 1. Detect operation kind.
    let kind = detect_kind(input, desc, prompt, keyinfo);

    // 2. Detect whether this is a PIN (smartcard) vs passphrase.
    let is_pin = kind == OperationKind::Smartcard
        || prompt.to_ascii_lowercase().contains("pin")
        || desc.to_ascii_lowercase().contains("enter the pin")
        || desc.to_ascii_lowercase().contains("admin pin");

    // 3. Parse structured fields from `SETDESC`.
    if !desc.is_empty() {
        parse_description_fields(desc, &mut primary_fields, &mut detail_fields);
    }

    // 4. Add Keygrip / Keyinfo to technical details (not cluttering the default view).
    if !keyinfo.is_empty() && keyinfo != "--clear" {
        let (prefix_label, grip) = if let Some(rest) = keyinfo.strip_prefix("s/") {
            ("SSH Keygrip", rest)
        } else if let Some(rest) = keyinfo.strip_prefix("n/") {
            ("Keygrip", rest)
        } else if let Some(rest) = keyinfo.strip_prefix("u/") {
            ("Keygrip", rest)
        } else {
            ("Keyinfo", keyinfo)
        };
        if !grip.is_empty() && !detail_fields.iter().any(|f| f.value == grip) {
            detail_fields.push(MetadataField {
                label: prefix_label.to_string(),
                value: format_keygrip(grip),
                monospace: true,
            });
        }
    }

    // 5. Add requesting process to technical details (and use friendly name in explanation).
    if let Some(caller) = input.owner {
        detail_fields.push(MetadataField {
            label: "Process".to_string(),
            value: caller.display_string(),
            monospace: false,
        });
    }

    // 6. Parse remaining PIN tries from `SETERROR` if present.
    let tries_remaining = input.error.and_then(parse_tries_remaining);

    // 7. Determine clear headline and plain-language explanation.
    let headline = determine_headline(input.title, kind, desc);
    let explanation = build_explanation(kind, desc, is_pin, input.owner, &primary_fields);

    let raw_description = if desc.is_empty() {
        None
    } else {
        Some(desc.to_string())
    };

    ParsedContext {
        kind,
        headline,
        explanation,
        primary_fields,
        detail_fields,
        raw_description,
        is_pin,
        tries_remaining,
    }
}

fn detect_kind(input: &ContextInput<'_>, desc: &str, prompt: &str, keyinfo: &str) -> OperationKind {
    if input.is_message {
        return OperationKind::Message;
    }
    if input.is_confirm {
        return OperationKind::Confirm;
    }

    let desc_lower = desc.to_ascii_lowercase();
    let prompt_lower = prompt.to_ascii_lowercase();

    // Check SSH first so SSH-on-YubiKey clearly explains SSH authentication!
    if keyinfo.starts_with("s/")
        || desc_lower.contains("ssh key")
        || desc_lower.contains("ssh-agent")
        || desc_lower.contains("sha256:")
    {
        return OperationKind::SshKey;
    }

    if desc_lower.contains("unlock the card")
        || desc_lower.contains("smartcard")
        || desc_lower.contains("cardno:")
        || desc_lower.contains("admin pin")
        || desc_lower.contains("reset code")
        || desc_lower.contains("yubikey")
        || (desc_lower.contains("number:") && desc_lower.contains("holder:"))
        || desc_lower.contains("[sigs done:")
    {
        return OperationKind::Smartcard;
    }

    if desc_lower.contains("openpgp")
        || desc_lower.contains("secret key")
        || desc_lower.contains("rsa key")
        || desc_lower.contains("eddsa key")
        || desc_lower.contains("ecc key")
        || desc_lower.contains("nistp")
        || desc_lower.contains("cv25519")
        || keyinfo.starts_with("n/")
    {
        return OperationKind::OpenPgpKey;
    }

    if prompt_lower.contains("pin") {
        return OperationKind::Smartcard;
    }

    OperationKind::Generic
}

fn determine_headline(custom_title: Option<&str>, kind: OperationKind, desc: &str) -> String {
    if let Some(title) = custom_title.map(str::trim).filter(|t| !t.is_empty())
        && !title.eq_ignore_ascii_case("pinentry")
        && !title.eq_ignore_ascii_case("pinentry-gnome3")
    {
        return title.to_string();
    }

    let desc_lower = desc.to_ascii_lowercase();
    match kind {
        OperationKind::Smartcard => {
            if desc_lower.contains("admin pin") {
                "Enter Admin PIN".to_string()
            } else if desc_lower.contains("reset code") {
                "Enter Reset Code".to_string()
            } else if desc_lower.contains("new pin") {
                "Set New PIN".to_string()
            } else {
                "Unlock Hardware Key".to_string()
            }
        }
        OperationKind::SshKey => "SSH Authentication".to_string(),
        OperationKind::OpenPgpKey => "Unlock OpenPGP Key".to_string(),
        OperationKind::Confirm => "Confirm Action".to_string(),
        OperationKind::Message => "Security Notice".to_string(),
        OperationKind::Generic => "Authentication Required".to_string(),
    }
}

fn build_explanation(
    kind: OperationKind,
    desc: &str,
    is_pin: bool,
    owner: Option<&CallerInfo>,
    primary_fields: &[MetadataField],
) -> String {
    let app = owner.and_then(CallerInfo::friendly_app_name);
    let desc_lower = desc.to_ascii_lowercase();

    match kind {
        OperationKind::Smartcard => {
            if desc_lower.contains("admin pin") {
                "Enter your hardware key's Admin PIN to change card settings.".to_string()
            } else if desc_lower.contains("reset code") {
                "Enter your Reset Code to unblock the hardware key PIN.".to_string()
            } else if desc_lower.contains("new pin") {
                "Choose a new PIN for your hardware security key.".to_string()
            } else if let Some(app_name) = app {
                format!("{app_name} needs your hardware key PIN to sign or decrypt.")
            } else {
                "Enter your PIN to unlock your hardware security key.".to_string()
            }
        }
        OperationKind::SshKey => {
            let secret_word = if is_pin || primary_fields.iter().any(|f| f.label == "Card") {
                "PIN"
            } else {
                "passphrase"
            };
            if let Some(app_name) = app {
                format!("{app_name} needs your {secret_word} to authenticate this SSH session.")
            } else {
                format!("Enter your {secret_word} to authenticate this SSH connection.")
            }
        }
        OperationKind::OpenPgpKey => {
            if desc_lower.contains("new passphrase") {
                "Choose a strong passphrase to protect this OpenPGP key.".to_string()
            } else if let Some(app_name) = app {
                format!("{app_name} needs your passphrase to unlock this OpenPGP key.")
            } else {
                "Enter your passphrase to unlock this OpenPGP key.".to_string()
            }
        }
        OperationKind::Confirm | OperationKind::Message => {
            // For confirmations and messages, show the first paragraph clearly.
            first_paragraph(desc).unwrap_or_else(|| "Please confirm this security action.".to_string())
        }
        OperationKind::Generic => {
            first_paragraph(desc).unwrap_or_else(|| "Enter your credentials to continue.".to_string())
        }
    }
}

fn first_paragraph(desc: &str) -> Option<String> {
    let lines: Vec<&str> = desc
        .lines()
        .map(str::trim)
        .take_while(|l| !l.is_empty())
        .collect();
    if lines.is_empty() {
        None
    } else {
        Some(lines.join(" "))
    }
}

fn parse_description_fields(
    desc: &str,
    primary_fields: &mut Vec<MetadataField>,
    detail_fields: &mut Vec<MetadataField>,
) {
    let lines: Vec<&str> = desc
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();

    let mut card_serial: Option<String> = None;
    let mut card_holder: Option<String> = None;
    let mut identity: Option<String> = None;
    let mut key_type: Option<String> = None;
    let mut key_id: Option<String> = None;
    let mut fingerprint: Option<String> = None;

    for &line in &lines {
        if let Some(val) = strip_prefix_ci(line, "Number:") {
            let val = val.trim();
            if !val.is_empty() {
                card_serial = Some(val.to_string());
            }
            continue;
        }

        if let Some(val) = strip_prefix_ci(line, "Holder:") {
            let val = val.trim();
            if !val.is_empty() {
                card_holder = Some(val.to_string());
            }
            continue;
        }

        if let Some(inner) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
            && let Some(sigs) = strip_prefix_ci(inner, "sigs done:")
        {
            detail_fields.push(MetadataField {
                label: "Signatures Made".to_string(),
                value: sigs.trim().to_string(),
                monospace: true,
            });
            continue;
        }

        if line.starts_with('"') && line.ends_with('"') && line.len() > 2 {
            identity = Some(line[1..line.len() - 1].to_string());
            continue;
        }

        if line.contains("-bit ") && line.contains(" key, ID ") {
            if let Some((alg, rest)) = line.split_once(" key, ID ") {
                key_type = Some(alg.trim().to_string());
                let kid = rest.trim().trim_end_matches(',').trim_end_matches('.');
                if !kid.is_empty() {
                    key_id = Some(kid.to_string());
                }
            }
            continue;
        }

        if let Some(rest) = strip_prefix_ci(line, "created ") {
            let cleaned = rest.trim().trim_end_matches('.');
            if let Some((date, main_part)) = cleaned.split_once('(') {
                detail_fields.push(MetadataField {
                    label: "Created".to_string(),
                    value: date.trim().to_string(),
                    monospace: false,
                });
                if let Some(main_id) =
                    strip_prefix_ci(main_part.trim_end_matches(')'), "main key ID ")
                {
                    detail_fields.push(MetadataField {
                        label: "Primary Key".to_string(),
                        value: main_id.trim().to_string(),
                        monospace: true,
                    });
                }
            } else {
                detail_fields.push(MetadataField {
                    label: "Created".to_string(),
                    value: cleaned.to_string(),
                    monospace: false,
                });
            }
            continue;
        }

        if line.starts_with("SHA256:") || line.starts_with("MD5:") {
            fingerprint = Some(line.to_string());
            continue;
        }

        if let Some(inner) = line.strip_prefix('(').and_then(|s| s.strip_suffix(')'))
            && let Some(cardno) = strip_prefix_ci(inner, "cardno:")
        {
            card_serial = Some(cardno.trim().to_string());
            continue;
        }
    }

    // Build concise primary fields (at most 2 clean rows by default).
    if let Some(id) = identity {
        primary_fields.push(MetadataField {
            label: "Identity".to_string(),
            value: id,
            monospace: false,
        });
    }
    if let Some(holder) = card_holder {
        primary_fields.push(MetadataField {
            label: "Holder".to_string(),
            value: holder,
            monospace: false,
        });
    }
    if let Some(fp) = fingerprint {
        let short_fp = if fp.len() > 24 {
            format!("{}…{}", &fp[..16], &fp[fp.len() - 6..])
        } else {
            fp.clone()
        };
        primary_fields.push(MetadataField {
            label: "Key".to_string(),
            value: short_fp,
            monospace: true,
        });
        if fp.len() > 24 {
            detail_fields.insert(
                0,
                MetadataField {
                    label: "Fingerprint".to_string(),
                    value: fp,
                    monospace: true,
                },
            );
        }
    }
    if let Some(serial) = card_serial {
        primary_fields.push(MetadataField {
            label: "Card".to_string(),
            value: serial,
            monospace: true,
        });
    }
    match (key_type, key_id) {
        (Some(alg), Some(kid)) => {
            primary_fields.push(MetadataField {
                label: "Key".to_string(),
                value: format!("{alg} ({kid})"),
                monospace: true,
            });
        }
        (Some(alg), None) => {
            primary_fields.push(MetadataField {
                label: "Key".to_string(),
                value: alg,
                monospace: false,
            });
        }
        (None, Some(kid)) => {
            primary_fields.push(MetadataField {
                label: "Key ID".to_string(),
                value: kid,
                monospace: true,
            });
        }
        (None, None) => {}
    }
}

/// Parses remaining tries from common GnuPG error strings, such as:
/// - "Bad PIN (try 2 of 3)" -> Some(2)
/// - "Bad PIN (1 try remaining)" -> Some(1)
/// - "PIN blocked" -> Some(0)
pub fn parse_tries_remaining(error: &str) -> Option<u32> {
    let lower = error.to_ascii_lowercase();
    if lower.contains("blocked") || lower.contains("locked") {
        return Some(0);
    }

    for suffix in [" tries remaining", " try remaining"] {
        if let Some(idx) = lower.find(suffix) {
            let before = lower[..idx].trim_end();
            let digits: String = before
                .chars()
                .rev()
                .take_while(|c| c.is_ascii_digit())
                .collect::<String>()
                .chars()
                .rev()
                .collect();
            if let Ok(n) = digits.parse::<u32>() {
                return Some(n);
            }
        }
    }

    if let Some(idx) = lower.find("try ") {
        let rest = &lower[idx + 4..];
        let mut tokens = rest.split_whitespace();
        if let (Some(x_str), Some("of"), Some(y_str)) =
            (tokens.next(), tokens.next(), tokens.next())
        {
            let x = x_str
                .trim_matches(|c: char| !c.is_ascii_digit())
                .parse::<u32>()
                .ok()?;
            let y = y_str
                .trim_matches(|c: char| !c.is_ascii_digit())
                .parse::<u32>()
                .ok()?;
            if y >= x {
                return Some(y - x + 1);
            }
        }
    }

    None
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() < prefix.len() {
        return None;
    }
    let head = s.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

fn format_keygrip(grip: &str) -> String {
    if grip.len() == 40 && grip.chars().all(|c| c.is_ascii_hexdigit()) {
        format!(
            "{} {} {} {} {}",
            &grip[0..8],
            &grip[8..16],
            &grip[16..24],
            &grip[24..32],
            &grip[32..40]
        )
    } else {
        grip.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_yubikey_smartcard_description() {
        let desc = "Please unlock the card\n\nNumber: 0006 12345678\nHolder: Jonas Example\n[sigs done: 42]";
        let ctx = parse_context(&ContextInput {
            description: Some(desc),
            prompt: Some("PIN:"),
            error: Some("Bad PIN (try 2 of 3)"),
            ..Default::default()
        });

        assert_eq!(ctx.kind, OperationKind::Smartcard);
        assert!(ctx.is_pin);
        assert_eq!(ctx.headline, "Unlock Hardware Key");
        assert_eq!(ctx.tries_remaining, Some(2));
        assert_eq!(ctx.primary_fields.len(), 2);
        assert!(ctx
            .primary_fields
            .iter()
            .any(|f| f.label == "Card" && f.value == "0006 12345678"));
        assert!(ctx
            .primary_fields
            .iter()
            .any(|f| f.label == "Holder" && f.value == "Jonas Example"));
        assert!(ctx
            .detail_fields
            .iter()
            .any(|f| f.label == "Signatures Made" && f.value == "42"));
    }

    #[test]
    fn parses_openpgp_key_description() {
        let desc = "Please enter the passphrase to unlock the OpenPGP secret key:\n\"Jonas Example <jonas@example.com>\"\n4096-bit RSA key, ID 1234567890ABCDEF,\ncreated 2023-01-15 (main key ID 1122334455667788).";
        let ctx = parse_context(&ContextInput {
            description: Some(desc),
            prompt: Some("Passphrase:"),
            keyinfo: Some("n/AABBCCDDEEFF00112233445566778899AABBCCDD"),
            ..Default::default()
        });

        assert_eq!(ctx.kind, OperationKind::OpenPgpKey);
        assert!(!ctx.is_pin);
        assert_eq!(ctx.headline, "Unlock OpenPGP Key");
        assert_eq!(ctx.primary_fields.len(), 2);
        assert!(ctx
            .primary_fields
            .iter()
            .any(|f| f.label == "Identity" && f.value == "Jonas Example <jonas@example.com>"));
        assert!(ctx
            .primary_fields
            .iter()
            .any(|f| f.label == "Key" && f.value == "4096-bit RSA (1234567890ABCDEF)"));
        assert!(ctx.detail_fields.iter().any(|f| f.label == "Created"));
        assert!(ctx.detail_fields.iter().any(|f| f.label == "Primary Key"));
        assert!(ctx.detail_fields.iter().any(|f| f.label == "Keygrip"));
    }

    #[test]
    fn parses_ssh_key_description() {
        let desc = "Please enter the passphrase for the ssh key\n  SHA256:abcdef1234567890\n  (cardno: 0006 87654321)";
        let ctx = parse_context(&ContextInput {
            description: Some(desc),
            keyinfo: Some("s/00112233445566778899AABBCCDDEEFF00112233"),
            ..Default::default()
        });

        assert_eq!(ctx.kind, OperationKind::SshKey);
        assert_eq!(ctx.headline, "SSH Authentication");
        assert!(ctx.explanation.contains("SSH"));
        assert!(ctx
            .primary_fields
            .iter()
            .any(|f| f.label == "Key" && f.value == "SHA256:abcdef1234567890"));
        assert!(ctx
            .primary_fields
            .iter()
            .any(|f| f.label == "Card" && f.value == "0006 87654321"));
    }

    #[test]
    fn parses_tries_remaining_variants() {
        assert_eq!(parse_tries_remaining("Bad PIN (1 try remaining)"), Some(1));
        assert_eq!(parse_tries_remaining("Bad PIN (2 tries remaining)"), Some(2));
        assert_eq!(parse_tries_remaining("Bad PIN (try 3 of 3)"), Some(1));
        assert_eq!(parse_tries_remaining("PIN blocked"), Some(0));
        assert_eq!(parse_tries_remaining("Bad Passphrase"), None);
    }
}
