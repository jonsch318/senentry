# assuan-pinentry

A reusable, UI-toolkit-agnostic Rust implementation of the GnuPG **Assuan pinentry** protocol.

## What's included

- **Assuan server loop (`server`)**: Handles `GETPIN`, `CONFIRM` (1-, 2-, and 3-button), `MESSAGE`, `SETDESC`, `SETPROMPT`, `SETTITLE`, `SETERROR`, `SETOK`, `SETCANCEL`, `SETNOTOK`, `SETREPEAT`, `SETREPEATERROR`, `SETQUALITYBAR` + `INQUIRE QUALITY`, `SETKEYINFO`, `SETTIMEOUT`, `OPTION`, `GETINFO`, `RESET`, `NOP`, and `BYE`.
- **Structured context parser (`context`)**: Parses `gpg-agent` descriptions (`SETDESC`), `SETKEYINFO`, `SETERROR` (including remaining PIN attempts), and `OPTION owner=<pid>/<uid>/<host>` into structured metadata for smartcards/YubiKeys, OpenPGP keys, and SSH keys.
- **Zeroized secret buffer (`secret`)**: `SecureString` with `zeroize` on drop, `mlock`/`munlock` on Unix, redacted `Debug`, and constant-time equality (`ct_eq`), plus a fallback passphrase quality estimator.
- **Assuan codec (`codec`)**: Percent-encoding/decoding, mnemonic stripping, and line-length limits.
- **GPG error codes (`error`)**: Standard `GPG_ERR_SOURCE_PINENTRY` error constants.

## Usage

Add `assuan-pinentry` to your `Cargo.toml`:

```toml
[dependencies]
assuan-pinentry = { path = "crates/assuan-pinentry" }
```

Implement `PinentryFrontend` and call `run_stdio` (or `run_server` with custom `BufRead`/`Write` streams):

```rust
use assuan_pinentry::{
    ConfirmRequest, ConfirmResult, MessageRequest, PinRequest, PinResult,
    PinentryFrontend, SecureString, ServerInfo, SessionState, run_stdio,
};

struct MyFrontend;

impl PinentryFrontend for MyFrontend {
    fn get_pin(
        &mut self,
        req: &PinRequest,
        _ttyname: Option<&str>,
        _quality_cb: Option<&mut dyn FnMut(&str) -> i32>,
    ) -> PinResult {
        let _ = &req.context.headline;
        PinResult::Entered {
            secret: SecureString::from_string("123456".to_string()),
            repeated: false,
        }
    }

    fn confirm(&mut self, _req: &ConfirmRequest, _ttyname: Option<&str>) -> ConfirmResult {
        ConfirmResult::Confirmed
    }

    fn message(&mut self, _req: &MessageRequest, _ttyname: Option<&str>) -> ConfirmResult {
        ConfirmResult::Confirmed
    }
}

fn main() -> std::io::Result<()> {
    let info = ServerInfo::new("my-pinentry", env!("CARGO_PKG_VERSION"), "my-pinentry");
    let mut frontend = MyFrontend;
    run_stdio(&info, SessionState::new(), &mut frontend)
}
```
