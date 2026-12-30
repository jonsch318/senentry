//! Property-based and structure-aware fuzz tests for `assuan-pinentry`.
//!
//! Runs deterministically as part of `cargo test`, and can be scaled up on demand:
//!
//! ```sh
//! ASSUAN_FUZZ_ITERS=50000 ASSUAN_FUZZ_SEED=42 cargo test -p assuan-pinentry --test fuzz --release
//! ```

use std::io::Cursor;

use assuan_pinentry::{
    CallerInfo, ConfirmRequest, ConfirmResult, ContextInput, MAX_ASSUAN_LINE, MessageRequest,
    PinRequest, PinResult, PinentryFrontend, SecureString, ServerInfo, SessionState,
    estimate_passphrase_quality, parse_context, parse_tries_remaining, percent_decode,
    percent_encode_str, run_server, strip_mnemonic,
};

/// Fast deterministic PRNG (SplitMix64) for reproducible fuzzing without external crates.
struct Rng(u64);

impl Rng {
    fn from_env(default_seed: u64) -> Self {
        let seed = std::env::var("ASSUAN_FUZZ_SEED")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(default_seed);
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn range(&mut self, upper: usize) -> usize {
        if upper == 0 {
            return 0;
        }
        (self.next_u64() as usize) % upper
    }

    fn coin(&mut self) -> bool {
        (self.next_u64() & 1) == 0
    }

    fn choose<'a, T>(&mut self, slice: &'a [T]) -> &'a T {
        &slice[self.range(slice.len())]
    }

    /// Generates an adversarial UTF-8 string mixing ASCII, percent escapes,
    /// control characters, underscores, and multi-byte Unicode.
    fn fuzz_string(&mut self, max_chars: usize, allow_nul: bool) -> String {
        const SPECIALS: &[char] = &[
            '%', '_', ':', '/', '\n', '\r', ' ', '\t', '"', '(', ')', '[', ']', '-', '=', '0', '9',
            'a', 'f', 'A', 'F', 'z', 'é', 'ü', 'ñ', '€', '中', '🔑', '🦀',
        ];
        let len = self.range(max_chars + 1);
        let mut s = String::with_capacity(len * 2);
        for _ in 0..len {
            match self.range(10) {
                0..=4 => {
                    let ch = *self.choose(SPECIALS);
                    s.push(ch);
                }
                5 if allow_nul => s.push('\0'),
                6 => {
                    // Printable ASCII
                    let b = (0x20 + self.range(0x5f)) as u8;
                    s.push(b as char);
                }
                7 => {
                    // Percent-like sequence (valid or malformed)
                    s.push('%');
                    if self.coin() {
                        s.push(*self.choose(&['0', '2', 'A', 'f', 'G', '%', 'ü']));
                    }
                    if self.coin() {
                        s.push(*self.choose(&['0', '5', 'A', 'D', 'Z', '\n']));
                    }
                }
                _ => {
                    // Random valid Unicode scalar value (excluding NUL if disallowed)
                    let cp = loop {
                        let raw = (self.next_u64() as u32) % 0x11_0000;
                        if (!allow_nul && raw == 0) || (0xD800..=0xDFFF).contains(&raw) {
                            continue;
                        }
                        if let Some(c) = char::from_u32(raw) {
                            break c;
                        }
                    };
                    s.push(cp);
                }
            }
        }
        s
    }

    fn fuzz_bytes(&mut self, max_len: usize) -> Vec<u8> {
        let len = self.range(max_len + 1);
        let mut buf = Vec::with_capacity(len);
        for _ in 0..len {
            buf.push((self.next_u64() & 0xff) as u8);
        }
        buf
    }
}

fn fuzz_iters(default_iters: usize) -> usize {
    std::env::var("ASSUAN_FUZZ_ITERS")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(default_iters)
}

#[test]
fn fuzz_codec_invariants() {
    let mut rng = Rng::from_env(0xC0DE_C001);
    let iters = fuzz_iters(2_000);

    for _ in 0..iters {
        // 1. Arbitrary string without NUL must round-trip cleanly through encode -> decode.
        let s = rng.fuzz_string(128, false);
        let encoded = percent_encode_str(&s);
        assert!(
            !encoded.contains('\n') && !encoded.contains('\r') && !encoded.contains('\0'),
            "percent_encode_str leaked raw control byte for input {s:?}: {encoded:?}"
        );
        let decoded = percent_decode(&encoded);
        assert_eq!(decoded, s, "roundtrip mismatch for {s:?}");

        // 2. Arbitrary string (including NUL and malformed %XX) must never panic or yield NUL.
        let dirty = rng.fuzz_string(128, true);
        let dec = percent_decode(&dirty);
        assert!(
            !dec.contains('\0'),
            "percent_decode returned embedded NUL for {dirty:?}"
        );

        // 3. strip_mnemonic never panics and never grows the string.
        let stripped = strip_mnemonic(&dirty);
        assert!(stripped.len() <= dirty.len());
    }
}

#[test]
fn fuzz_context_parser_and_caller() {
    let mut rng = Rng::from_env(0xC047_E871);
    let iters = fuzz_iters(2_000);

    let line_templates = [
        "Please unlock the card",
        "Number: ",
        "Holder: ",
        "[sigs done: ",
        "SHA256:",
        "MD5:",
        "(cardno: ",
        "created ",
        "4096-bit RSA key, ID ",
        "Please enter the passphrase for the ssh key",
        "Please enter the passphrase to unlock the OpenPGP secret key:",
        "Admin PIN",
        "Reset Code",
        "New PIN",
    ];

    for _ in 0..iters {
        // Build structure-aware + random multi-line descriptions.
        let line_count = rng.range(8);
        let mut desc_lines = Vec::with_capacity(line_count);
        for _ in 0..line_count {
            let line = match rng.range(4) {
                0 => {
                    let prefix = *rng.choose(&line_templates);
                    let suffix = rng.fuzz_string(48, false);
                    if prefix.starts_with('[') {
                        format!("{prefix}{suffix}]")
                    } else if prefix.starts_with('(') {
                        format!("{prefix}{suffix})")
                    } else {
                        format!("{prefix}{suffix}")
                    }
                }
                1 => format!("\"{}\"", rng.fuzz_string(40, false)),
                2 => format!(
                    "created {} (main key ID {})",
                    rng.fuzz_string(16, false),
                    rng.fuzz_string(20, false)
                ),
                _ => rng.fuzz_string(64, false),
            };
            desc_lines.push(line);
        }
        let desc = desc_lines.join("\n");

        let title = rng.coin().then(|| rng.fuzz_string(32, false));
        let prompt = rng.coin().then(|| rng.fuzz_string(24, false));
        let keyinfo = rng.coin().then(|| {
            let prefix = *rng.choose(&["n/", "s/", "u/", "--clear", ""]);
            format!("{prefix}{}", rng.fuzz_string(44, false))
        });

        // Adversarial error strings for parse_tries_remaining.
        let error = rng.coin().then(|| match rng.range(5) {
            0 => format!("Bad PIN (try {} of {})", rng.next_u64(), rng.next_u64()),
            1 => format!("Bad PIN ({} tries remaining)", rng.next_u64()),
            2 => format!("{} try remaining", rng.fuzz_string(12, false)),
            3 => format!("Card {} blocked {}", rng.fuzz_string(8, false), rng.fuzz_string(8, false)),
            _ => rng.fuzz_string(48, false),
        });
        if let Some(err) = &error {
            let _ = parse_tries_remaining(err);
        }

        // Adversarial OPTION owner strings.
        let owner_raw = match rng.range(3) {
            0 => format!("{}/{}/{}", rng.next_u64(), rng.next_u64(), rng.fuzz_string(20, false)),
            1 => format!("{}/1000/localhost", std::process::id()),
            _ => rng.fuzz_string(32, false),
        };
        let owner = CallerInfo::from_owner_option(&owner_raw);
        if let Some(c) = &owner {
            let _ = c.friendly_app_name();
            let _ = c.display_string();
        }

        let ctx = parse_context(&ContextInput {
            title: title.as_deref(),
            description: Some(&desc),
            prompt: prompt.as_deref(),
            error: error.as_deref(),
            keyinfo: keyinfo.as_deref(),
            owner: owner.as_ref(),
            is_confirm: rng.coin(),
            is_message: rng.coin(),
        });

        assert!(!ctx.headline.is_empty());
        assert!(!ctx.explanation.is_empty());
    }
}

#[test]
fn fuzz_secure_string_and_quality_estimator() {
    let mut rng = Rng::from_env(0x5EC0_0001);
    let iters = fuzz_iters(2_000);

    for _ in 0..iters {
        let a_raw = rng.fuzz_string(128, false);
        let b_raw = if rng.coin() {
            a_raw.clone()
        } else {
            rng.fuzz_string(128, false)
        };

        let a = SecureString::from_string(a_raw.clone());
        let b = SecureString::from_string(b_raw.clone());

        assert_eq!(a.as_str(), a_raw);
        assert_eq!(a.len(), a_raw.len());
        assert_eq!(a.is_empty(), a_raw.is_empty());
        assert_eq!(a.ct_eq(&b), a_raw == b_raw);
        assert_eq!(b.ct_eq(&a), a_raw == b_raw);
        assert_eq!(format!("{a:?}"), "SecureString([REDACTED])");

        let score = estimate_passphrase_quality(&a_raw);
        assert!(
            (0..=100).contains(&score),
            "quality score out of range for {a_raw:?}: {score}"
        );
    }
}

struct FuzzFrontend {
    rng: Rng,
}

impl PinentryFrontend for FuzzFrontend {
    fn get_pin(
        &mut self,
        _req: &PinRequest,
        _ttyname: Option<&str>,
        quality_cb: Option<&mut dyn FnMut(&str) -> i32>,
    ) -> PinResult {
        if let Some(cb) = quality_cb {
            let probes = self.rng.range(3);
            for _ in 0..probes {
                let max_len = if self.rng.coin() { 64 } else { 1_200 };
                let candidate = self.rng.fuzz_string(max_len, false);
                let score = cb(&candidate);
                assert!((-100..=100).contains(&score));
            }
        }

        match self.rng.range(6) {
            0 => PinResult::Canceled,
            1 => PinResult::Timeout,
            2 => {
                // Deliberately test long secrets (> 900 bytes) with multi-byte UTF-8 and `%`
                // to exercise chunking across Assuan `D ` lines.
                let long_secret = self.rng.fuzz_string(1_500, false);
                PinResult::Entered {
                    secret: SecureString::from_string(long_secret),
                    repeated: self.rng.coin(),
                }
            }
            _ => {
                let secret = self.rng.fuzz_string(64, false);
                PinResult::Entered {
                    secret: SecureString::from_string(secret),
                    repeated: self.rng.coin(),
                }
            }
        }
    }

    fn confirm(&mut self, _req: &ConfirmRequest, _ttyname: Option<&str>) -> ConfirmResult {
        *self.rng.choose(&[
            ConfirmResult::Confirmed,
            ConfirmResult::NotConfirmed,
            ConfirmResult::Canceled,
            ConfirmResult::Timeout,
        ])
    }

    fn message(&mut self, _req: &MessageRequest, _ttyname: Option<&str>) -> ConfirmResult {
        *self.rng.choose(&[
            ConfirmResult::Confirmed,
            ConfirmResult::Canceled,
            ConfirmResult::Timeout,
        ])
    }
}

#[test]
fn fuzz_assuan_server_structured_sessions() {
    let mut rng = Rng::from_env(0xA550_AA01);
    let iters = fuzz_iters(500);
    let info = ServerInfo::new("fuzz-pinentry", "0.1.0", "fuzz");

    let commands = [
        "NOP",
        "RESET",
        "SETDESC",
        "SETPROMPT",
        "SETTITLE",
        "SETERROR",
        "SETOK",
        "SETCANCEL",
        "SETNOTOK",
        "SETKEYINFO",
        "SETREPEAT",
        "SETREPEATERROR",
        "SETQUALITYBAR",
        "SETQUALITYBAR_TT",
        "SETGENPIN",
        "SETGENPIN_TT",
        "SETTIMEOUT",
        "OPTION",
        "GETINFO",
        "CLEARPASSPHRASE",
        "GETPIN",
        "CONFIRM",
        "MESSAGE",
        "UNKNOWN_CMD",
    ];

    let options = [
        "grab",
        "no-grab",
        "ttyname=/dev/pts/1",
        "ttytype=xterm-256color",
        "lc-ctype=en_US.UTF-8",
        "lc-messages=en_US.UTF-8",
        "display=:0",
        "default-ok=_OK",
        "default-cancel=_Cancel",
        "default-yes=_Yes",
        "default-no=_No",
        "default-prompt=PIN:",
        "allow-external-password-cache",
        "owner=1/0/localhost",
        "unknown-option=value",
    ];

    let getinfo_args = ["pid", "version", "flavor", "ttyinfo", "bogus"];

    for i in 0..iters {
        let mut script = String::new();
        let num_lines = 1 + rng.range(30);

        for _ in 0..num_lines {
            match rng.range(12) {
                0 => {
                    // Comment or blank line
                    if rng.coin() {
                        script.push_str("# comment line\n");
                    } else {
                        script.push('\n');
                    }
                }
                1 => {
                    // Over-long line (> MAX_ASSUAN_LINE)
                    script.push_str("SETDESC ");
                    script.push_str(&"a".repeat(MAX_ASSUAN_LINE + 50));
                    script.push('\n');
                }
                _ => {
                    let cmd = *rng.choose(&commands);
                    let line = match cmd {
                        "OPTION" => {
                            if rng.coin() {
                                format!("OPTION {}", rng.choose(&options))
                            } else {
                                let arg = percent_encode_str(&rng.fuzz_string(32, false));
                                format!("OPTION {arg}")
                            }
                        }
                        "GETINFO" => format!("GETINFO {}", rng.choose(&getinfo_args)),
                        "SETTIMEOUT" => {
                            if rng.coin() {
                                format!("SETTIMEOUT {}", rng.range(120))
                            } else {
                                format!("SETTIMEOUT {}", percent_encode_str(&rng.fuzz_string(12, false)))
                            }
                        }
                        "CONFIRM" => {
                            if rng.coin() {
                                "CONFIRM --one-button".to_string()
                            } else {
                                "CONFIRM".to_string()
                            }
                        }
                        "GETPIN" => {
                            // Follow GETPIN with possible INQUIRE QUALITY responses so
                            // quality_cb exercises both valid and aborted inquiry loops.
                            let mut chunk = String::from("GETPIN\n");
                            if rng.coin() {
                                chunk.push_str("D 75\nEND\n");
                            } else if rng.coin() {
                                chunk.push_str("CAN\n");
                            }
                            chunk
                        }
                        "NOP" | "RESET" | "MESSAGE" | "CLEARPASSPHRASE" => cmd.to_string(),
                        _ => {
                            let arg = percent_encode_str(&rng.fuzz_string(80, false));
                            format!("{cmd} {arg}")
                        }
                    };
                    script.push_str(&line);
                    if !line.ends_with('\n') {
                        if rng.coin() {
                            script.push_str("\r\n");
                        } else {
                            script.push('\n');
                        }
                    }
                }
            }
        }
        if rng.coin() {
            script.push_str("BYE\n");
        }

        let mut output = Vec::new();
        let mut frontend = FuzzFrontend {
            rng: Rng(0xFE00_0000 ^ (i as u64)),
        };

        run_server(
            Cursor::new(script.as_bytes()),
            &mut output,
            &info,
            SessionState::new(),
            &mut frontend,
        )
        .expect("run_server should handle any valid UTF-8 script without I/O error");

        let transcript = String::from_utf8(output).expect("server output must be valid UTF-8");
        assert!(
            transcript.starts_with("OK Pleased to meet you, fuzz-pinentry 0.1.0\n"),
            "missing greeting banner"
        );

        for out_line in transcript.lines() {
            assert!(
                out_line.len() <= MAX_ASSUAN_LINE,
                "server emitted line exceeding MAX_ASSUAN_LINE ({} bytes)",
                out_line.len()
            );
            assert!(
                out_line.starts_with("OK")
                    || out_line.starts_with("ERR ")
                    || out_line.starts_with("D ")
                    || out_line.starts_with("S ")
                    || out_line.starts_with("INQUIRE "),
                "unexpected Assuan response line: {out_line:?}"
            );
        }
    }
}

#[test]
fn fuzz_assuan_server_raw_arbitrary_bytes() {
    let mut rng = Rng::from_env(0xBAAD_F00D);
    let iters = fuzz_iters(500);
    let info = ServerInfo::default();

    for i in 0..iters {
        let bytes = rng.fuzz_bytes(2048);
        let mut output = Vec::new();
        let mut frontend = FuzzFrontend {
            rng: Rng(0xBEEF_0000 ^ (i as u64)),
        };

        // Raw arbitrary bytes may contain invalid UTF-8 (which cleanly returns io::Error),
        // or valid UTF-8 garbage; either way it must never panic.
        let _ = run_server(
            Cursor::new(bytes),
            &mut output,
            &info,
            SessionState::new(),
            &mut frontend,
        );
    }
}
