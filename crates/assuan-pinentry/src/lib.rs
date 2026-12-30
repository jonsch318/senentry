//! Reusable Assuan pinentry protocol implementation for GnuPG, YubiKey / OpenPGP
//! smartcards, and SSH authentication.
//!
//! This crate is UI-toolkit agnostic: implement [`PinentryFrontend`] for your
//! GUI, TUI, or custom backend and hand it to [`run_server`] or [`run_stdio`].
//!
//! # Example
//!
//! ```rust
//! use std::io::Cursor;
//! use assuan_pinentry::{
//!     ConfirmRequest, ConfirmResult, MessageRequest, PinRequest, PinResult,
//!     PinentryFrontend, SecureString, ServerInfo, SessionState, run_server,
//! };
//!
//! struct MyFrontend;
//!
//! impl PinentryFrontend for MyFrontend {
//!     fn get_pin(
//!         &mut self,
//!         _req: &PinRequest,
//!         _ttyname: Option<&str>,
//!         _quality_cb: Option<&mut dyn FnMut(&str) -> i32>,
//!     ) -> PinResult {
//!         PinResult::Entered {
//!             secret: SecureString::from_string("123456".to_string()),
//!             repeated: false,
//!         }
//!     }
//!
//!     fn confirm(&mut self, _req: &ConfirmRequest, _ttyname: Option<&str>) -> ConfirmResult {
//!         ConfirmResult::Confirmed
//!     }
//!
//!     fn message(&mut self, _req: &MessageRequest, _ttyname: Option<&str>) -> ConfirmResult {
//!         ConfirmResult::Confirmed
//!     }
//! }
//!
//! let input = Cursor::new("SETDESC Please unlock the card\nGETPIN\nBYE\n");
//! let mut output = Vec::new();
//! let info = ServerInfo::new("my-pinentry", "0.1.0", "my-pinentry");
//! let mut frontend = MyFrontend;
//!
//! run_server(input, &mut output, &info, SessionState::new(), &mut frontend).unwrap();
//! let transcript = String::from_utf8(output).unwrap();
//! assert!(transcript.contains("D 123456\nOK\n"));
//! ```

pub mod codec;
pub mod context;
pub mod error;
pub mod secret;
pub mod server;

pub use codec::{MAX_ASSUAN_LINE, percent_decode, percent_encode_str, strip_mnemonic};
pub use context::{
    CallerInfo, ContextInput, MetadataField, OperationKind, ParsedContext, parse_context,
    parse_tries_remaining,
};
pub use error::{
    GPG_ERR_ASS_UNKNOWN_CMD, GPG_ERR_CANCELED, GPG_ERR_INV_VALUE, GPG_ERR_NOT_CONFIRMED,
    GPG_ERR_SOURCE_PINENTRY, GPG_ERR_TIMEOUT,
};
pub use secret::{SecureString, estimate_passphrase_quality};
pub use server::{
    ConfirmRequest, ConfirmResult, MessageRequest, PinRequest, PinResult, PinentryFrontend,
    ServerInfo, SessionState, run_server, run_stdio,
};
