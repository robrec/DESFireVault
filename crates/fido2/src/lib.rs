//! Minimal CTAP2 client for the FIDO2 `hmac-secret` extension, over any
//! ISO 7816 transport (NFC via Proxmark3; the same [`desfire::Transport`]
//! trait the card uses).
//!
//! DESFireVault uses it to turn a security key into a key-slot factor: the
//! key computes HMAC(secret only it knows, salt from the vault header) and
//! that 32-byte value unwraps the vault key. See DESIGN.md.

pub mod cbor;
pub mod client;
pub mod hid;
#[cfg(any(test, feature = "mock"))]
pub mod mock;
pub mod nfc;
pub mod pin;

pub use client::{Client, Info, MIN_RETRIES, PinToken};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("reader: {0}")]
    Transport(#[from] desfire::TransportError),
    #[error(transparent)]
    Cbor(#[from] cbor::CborError),
    #[error("USB: {0}")]
    Usb(String),
    #[error("no FIDO security key found on USB")]
    NoUsbKey,
    #[error("not a FIDO security key (no FIDO applet)")]
    NotFido,
    #[error("unexpected answer from the security key: {0}")]
    Protocol(&'static str),
    #[error("security key answered status word {0:04X}")]
    Sw(u16),
    #[error("security key error {code:#04x} ({name})", code = .0, name = ctap_name(*.0))]
    Ctap(u8),
    #[error("the security key did not answer in time")]
    Timeout,
    #[error("the security key has no FIDO2 PIN set")]
    PinNotSet,
    #[error("this security key needs its PIN for this step")]
    PinRequired,
    #[error("wrong PIN ({0} tries left on the security key)")]
    WrongPin(u32),
    #[error(
        "only {0} PIN tries left on the security key; refusing to risk blocking it (unlock it with the vendor tool first)"
    )]
    TooFewRetries(u32),
    #[error(
        "the PIN of this security key is blocked; only a FIDO reset (which deletes all its passkeys) helps"
    )]
    PinBlocked,
    #[error(
        "too many wrong PINs in a row; remove the security key from the reader and present it again"
    )]
    PinAuthBlocked,
    #[error("this security key does not know the credential (a different key?)")]
    NoCredential,
    #[error("the security key does not support hmac-secret")]
    NoHmacSecret,
    #[error("the user did not confirm on the security key")]
    Denied,
    #[error("{0}")]
    Invalid(&'static str),
}

/// Map raw CTAP status codes to the errors a user can act on.
pub(crate) fn ctap_err(e: Error) -> Error {
    match e {
        Error::Ctap(0x31) => Error::WrongPin(0),
        Error::Ctap(0x32) => Error::PinBlocked,
        Error::Ctap(0x34) => Error::PinAuthBlocked,
        Error::Ctap(0x36) => Error::PinRequired,
        Error::Ctap(0x2E) => Error::NoCredential,
        Error::Ctap(0x27) | Error::Ctap(0x2F) => Error::Denied,
        e => e,
    }
}

pub fn ctap_name(c: u8) -> &'static str {
    match c {
        0x01 => "INVALID_COMMAND",
        0x02 => "INVALID_PARAMETER",
        0x03 => "INVALID_LENGTH",
        0x11 => "CBOR_UNEXPECTED_TYPE",
        0x12 => "INVALID_CBOR",
        0x14 => "MISSING_PARAMETER",
        0x16 => "UNSUPPORTED_EXTENSION",
        0x26 => "UNSUPPORTED_ALGORITHM",
        0x27 => "OPERATION_DENIED",
        0x2E => "NO_CREDENTIALS",
        0x2F => "USER_ACTION_TIMEOUT",
        0x31 => "PIN_INVALID",
        0x32 => "PIN_BLOCKED",
        0x33 => "PIN_AUTH_INVALID",
        0x34 => "PIN_AUTH_BLOCKED",
        0x35 => "PIN_NOT_SET",
        0x36 => "PIN_REQUIRED",
        _ => "other",
    }
}
