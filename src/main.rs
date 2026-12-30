mod security;
mod tty;
mod ui;

use std::env;
use std::process::ExitCode;

use assuan_pinentry::{
    CallerInfo, ConfirmRequest, ContextInput, PinRequest, PinResult, PinentryFrontend, ServerInfo,
    SessionState, estimate_passphrase_quality, parse_context, run_stdio,
};
use crate::ui::HybridFrontend;

struct CliOptions {
    session: SessionState,
    force_tty: bool,
    demo: Option<String>,
    show_version: bool,
    show_help: bool,
}

fn parse_cli_args() -> CliOptions {
    let mut opts = CliOptions {
        session: SessionState::new(),
        force_tty: false,
        demo: None,
        show_version: false,
        show_help: false,
    };

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => opts.show_help = true,
            "-V" | "--version" => opts.show_version = true,
            "-g" | "--no-global-grab" => opts.session.grab = false,
            "--tty" => opts.force_tty = true,
            "-d" | "--debug" => {
                // Accepted for pinentry CLI compatibility; intentionally does NOT log secrets.
            }
            "-D" | "--display" => {
                if let Some(val) = args.next() {
                    // SAFETY: Setting DISPLAY before GTK init on single-threaded startup.
                    unsafe {
                        env::set_var("DISPLAY", &val);
                    }
                    opts.session.display = Some(val);
                }
            }
            "-T" | "--ttyname" => {
                opts.session.ttyname = args.next();
            }
            "-N" | "--ttytype" => {
                opts.session.ttytype = args.next();
            }
            "-C" | "--lc-ctype" => {
                opts.session.lc_ctype = args.next();
            }
            "-M" | "--lc-messages" => {
                opts.session.lc_messages = args.next();
            }
            "-o" | "--timeout" => {
                if let Some(val) = args.next()
                    && let Ok(secs) = val.parse::<u32>()
                {
                    opts.session.default_timeout = secs;
                }
            }
            "-W" | "--parent-wid" => {
                let _ = args.next();
            }
            "--demo" => {
                opts.demo = Some(args.next().unwrap_or_else(|| "yubikey".to_string()));
            }
            other if other.starts_with("--display=") => {
                let val = other.trim_start_matches("--display=").to_string();
                unsafe {
                    env::set_var("DISPLAY", &val);
                }
                opts.session.display = Some(val);
            }
            other if other.starts_with("--ttyname=") => {
                opts.session.ttyname = Some(other.trim_start_matches("--ttyname=").to_string());
            }
            other if other.starts_with("--ttytype=") => {
                opts.session.ttytype = Some(other.trim_start_matches("--ttytype=").to_string());
            }
            other if other.starts_with("--timeout=") => {
                if let Ok(secs) = other.trim_start_matches("--timeout=").parse::<u32>() {
                    opts.session.default_timeout = secs;
                }
            }
            other if other.starts_with("--demo=") => {
                opts.demo = Some(other.trim_start_matches("--demo=").to_string());
            }
            _ => {
                // Ignore unrecognized legacy pinentry flags to stay compatible with gpg-agent.
            }
        }
    }

    opts
}

fn print_help() {
    println!(
        "senentry {} — Fast, secure GTK4/libadwaita pinentry for GnuPG, YubiKey & SSH

USAGE:
    senentry [OPTIONS]

OPTIONS:
    -D, --display <DISPLAY>   Set X11 display
    -T, --ttyname <PATH>      Set terminal device for TTY fallback
    -N, --ttytype <TYPE>      Set terminal type
    -C, --lc-ctype <LOCALE>   Set LC_CTYPE
    -M, --lc-messages <LOC>   Set LC_MESSAGES
    -o, --timeout <SECONDS>   Auto-cancel dialog after N seconds
    -g, --no-global-grab      Do not grab keyboard globally
        --tty                 Force terminal fallback mode
        --demo <MODE>         Preview UI dialog (yubikey|gpg|ssh|repeat|error|confirm)
    -V, --version             Print version information
    -h, --help                Print this help message

CONFIGURE GNUPG:
    Add to ~/.gnupg/gpg-agent.conf:
        pinentry-program /usr/local/bin/senentry
    Then reload the agent:
        gpgconf --kill gpg-agent",
        env!("CARGO_PKG_VERSION")
    );
}

fn run_demo(mode: &str, force_tty: bool) -> ExitCode {
    let mut frontend = HybridFrontend::new(force_tty);
    let current_pid = std::process::id();
    let owner = CallerInfo::from_owner_option(&format!("{current_pid}/1000/localhost"));

    match mode {
        "confirm" => {
            let ctx = parse_context(&ContextInput {
                title: Some("Sign Git Commit"),
                description: Some(
                    "Allow signing commit on branch main with your hardware security key?\n\nNumber: 0006 12345678\nHolder: Senentry Example",
                ),
                owner: owner.as_ref(),
                is_confirm: true,
                ..Default::default()
            });
            let req = ConfirmRequest {
                context: ctx,
                ok_label: "Allow".to_string(),
                cancel_label: Some("Cancel".to_string()),
                not_ok_label: Some("Deny".to_string()),
                one_button: false,
                timeout_secs: 30,
            };
            let res = frontend.confirm(&req, None);
            println!("Demo result: {res:?}");
        }
        "gpg" => {
            let desc = "Please enter the passphrase to unlock the OpenPGP secret key:\n\"Senentry Example <senentry@example.com>\"\n4096-bit RSA key, ID 8F4A2B9C10D3E571,\ncreated 2024-03-18 (main key ID 1122334455667788).";
            let ctx = parse_context(&ContextInput {
                description: Some(desc),
                prompt: Some("Passphrase:"),
                keyinfo: Some("n/AABBCCDDEEFF00112233445566778899AABBCCDD"),
                owner: owner.as_ref(),
                ..Default::default()
            });
            let req = PinRequest {
                context: ctx,
                prompt: Some("Passphrase:".to_string()),
                error: None,
                ok_label: "Unlock".to_string(),
                cancel_label: "Cancel".to_string(),
                repeat_prompt: None,
                repeat_error: None,
                quality_bar_label: None,
                quality_bar_tooltip: None,
                timeout_secs: 60,
            };
            print_demo_pin_result(frontend.get_pin(&req, None, None));
        }
        "ssh" => {
            let desc = "Please enter the passphrase for the ssh key\n  SHA256:9xK2pL7vQ4mR8tW1yZ3bN5cF6hJ0dG2eA4sU8iO0pQ\n  (cardno: 0006 24681357)";
            let ctx = parse_context(&ContextInput {
                description: Some(desc),
                prompt: Some("PIN:"),
                keyinfo: Some("s/11223344556677889900AABBCCDDEEFF00112233"),
                owner: owner.as_ref(),
                ..Default::default()
            });
            let req = PinRequest {
                context: ctx,
                prompt: Some("PIN:".to_string()),
                error: None,
                ok_label: "Authenticate".to_string(),
                cancel_label: "Cancel".to_string(),
                repeat_prompt: None,
                repeat_error: None,
                quality_bar_label: None,
                quality_bar_tooltip: None,
                timeout_secs: 45,
            };
            print_demo_pin_result(frontend.get_pin(&req, None, None));
        }
        "repeat" => {
            let desc = "Please enter a new passphrase for the OpenPGP key:\n\"Senentry Example <senentry@example.com>\"";
            let ctx = parse_context(&ContextInput {
                title: Some("Set New Passphrase"),
                description: Some(desc),
                prompt: Some("New Passphrase:"),
                owner: owner.as_ref(),
                ..Default::default()
            });
            let req = PinRequest {
                context: ctx,
                prompt: Some("New Passphrase:".to_string()),
                error: None,
                ok_label: "Set Passphrase".to_string(),
                cancel_label: "Cancel".to_string(),
                repeat_prompt: Some("Confirm Passphrase:".to_string()),
                repeat_error: Some("The two passphrases do not match.".to_string()),
                quality_bar_label: Some("Passphrase Strength".to_string()),
                quality_bar_tooltip: Some("Estimated passphrase strength".to_string()),
                timeout_secs: 0,
            };
            let mut quality = |s: &str| estimate_passphrase_quality(s);
            print_demo_pin_result(frontend.get_pin(&req, None, Some(&mut quality)));
        }
        "error" => {
            let desc = "Please unlock the card\n\nNumber: 0006 12345678\nHolder: Senentry Example\n[sigs done: 128]";
            let err = "Bad PIN (try 3 of 3)";
            let ctx = parse_context(&ContextInput {
                description: Some(desc),
                prompt: Some("PIN:"),
                error: Some(err),
                owner: owner.as_ref(),
                ..Default::default()
            });
            let req = PinRequest {
                context: ctx,
                prompt: Some("PIN:".to_string()),
                error: Some(err.to_string()),
                ok_label: "Unlock".to_string(),
                cancel_label: "Cancel".to_string(),
                repeat_prompt: None,
                repeat_error: None,
                quality_bar_label: None,
                quality_bar_tooltip: None,
                timeout_secs: 30,
            };
            print_demo_pin_result(frontend.get_pin(&req, None, None));
        }
        _ => {
            // Default: YubiKey / OpenPGP Smartcard unlock
            let desc = "Please unlock the card\n\nNumber: 0006 12345678\nHolder: Senentry Example\n[sigs done: 128]";
            let ctx = parse_context(&ContextInput {
                description: Some(desc),
                prompt: Some("PIN:"),
                keyinfo: Some("n/AABBCCDDEEFF00112233445566778899AABBCCDD"),
                owner: owner.as_ref(),
                ..Default::default()
            });
            let req = PinRequest {
                context: ctx,
                prompt: Some("PIN:".to_string()),
                error: None,
                ok_label: "Unlock".to_string(),
                cancel_label: "Cancel".to_string(),
                repeat_prompt: None,
                repeat_error: None,
                quality_bar_label: None,
                quality_bar_tooltip: None,
                timeout_secs: 45,
            };
            print_demo_pin_result(frontend.get_pin(&req, None, None));
        }
    }

    ExitCode::SUCCESS
}

fn print_demo_pin_result(res: PinResult) {
    match res {
        PinResult::Entered { secret, repeated } => {
            println!(
                "Demo result: entered secret ({} bytes, repeated={repeated}) — value redacted and zeroized.",
                secret.len()
            );
        }
        PinResult::Canceled => println!("Demo result: Canceled"),
        PinResult::Timeout => println!("Demo result: Timeout"),
    }
}

fn main() -> ExitCode {
    // Disable core dumps and install sanitized panic hook immediately.
    // PR_SET_DUMPABLE is locked down right after GTK loads portal settings
    // (or before TTY input) so system theme detection works cleanly.
    security::harden_early();

    let opts = parse_cli_args();

    if opts.show_version {
        println!("senentry {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }

    if opts.show_help {
        print_help();
        return ExitCode::SUCCESS;
    }

    if let Some(demo_mode) = opts.demo {
        return run_demo(&demo_mode, opts.force_tty);
    }

    let server_info = ServerInfo::new("senentry", env!("CARGO_PKG_VERSION"), "senentry-gtk4");
    let mut frontend = HybridFrontend::new(opts.force_tty);

    if let Err(err) = run_stdio(&server_info, opts.session, &mut frontend) {
        eprintln!("senentry: protocol I/O error: {err}");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}
