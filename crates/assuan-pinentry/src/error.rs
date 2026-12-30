//! GnuPG / libgpg-error status codes used by Assuan pinentry servers.

/// GPG error source for pinentry (`GPG_ERR_SOURCE_PINENTRY = 5`).
pub const GPG_ERR_SOURCE_PINENTRY: u32 = 5 << 24;

/// Invalid value (`GPG_ERR_INV_VALUE`).
pub const GPG_ERR_INV_VALUE: u32 = GPG_ERR_SOURCE_PINENTRY | 55;

/// Operation timed out (`GPG_ERR_TIMEOUT`).
pub const GPG_ERR_TIMEOUT: u32 = GPG_ERR_SOURCE_PINENTRY | 62;

/// Operation cancelled by user (`GPG_ERR_CANCELED`).
pub const GPG_ERR_CANCELED: u32 = GPG_ERR_SOURCE_PINENTRY | 99;

/// Action explicitly rejected via the "not ok" button (`GPG_ERR_NOT_CONFIRMED`).
pub const GPG_ERR_NOT_CONFIRMED: u32 = GPG_ERR_SOURCE_PINENTRY | 114;

/// Unknown Assuan IPC command (`GPG_ERR_ASS_UNKNOWN_CMD`).
pub const GPG_ERR_ASS_UNKNOWN_CMD: u32 = GPG_ERR_SOURCE_PINENTRY | 275;
