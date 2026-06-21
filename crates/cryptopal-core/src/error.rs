use crate::symmetric::BlockMode;
use crate::types::KeyAlgorithm;
use std::fmt;

/// Unified error type for CryptoPAL library operations.
#[derive(Debug)]
#[non_exhaustive]
pub enum CryptopalError {
    InvalidHex { message: String },
    InvalidBase64 { message: String },
    InvalidFormat { message: String },
    InvalidKey {
        algorithm: KeyAlgorithm,
        expected_len: usize,
        actual_len: usize,
    },
    InvalidIv {
        expected_len: usize,
        actual_len: usize,
    },
    InvalidBlockSize { expected: usize, actual: usize },
    Padding(PaddingError),
    Decrypt {
        mode: BlockMode,
        reason: String,
    },
    MissingIv { mode: BlockMode },
    Regex(regex::Error),
    Pipeline { step: String, message: String },
    LengthMismatch { a_len: usize, b_len: usize },
    InsufficientData { needed: usize, actual: usize },
    OracleFailed { reason: String },
    MessageTooLarge {
        max_bytes: usize,
        actual_bytes: usize,
    },
    Aead {
        reason: String,
    },
    Signature {
        reason: String,
    },
    Asn1 {
        message: String,
    },
    Io(std::io::Error),
}

/// PKCS#7 padding validation failures.
#[derive(Debug)]
pub enum PaddingError {
    EmptyInput,
    BadPaddingByte { value: u8 },
    TrailingBytes { unpadded_len: usize, total_len: usize },
}

impl fmt::Display for PaddingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyInput => write!(f, "empty input"),
            Self::BadPaddingByte { value } => write!(f, "invalid padding byte 0x{value:02x}"),
            Self::TrailingBytes {
                unpadded_len,
                total_len,
            } => write!(
                f,
                "trailing bytes after unpad ({unpadded_len} of {total_len} bytes valid)"
            ),
        }
    }
}

impl std::error::Error for PaddingError {}

impl fmt::Display for CryptopalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHex { message } => write!(f, "invalid hex: {message}"),
            Self::InvalidBase64 { message } => write!(f, "invalid base64: {message}"),
            Self::InvalidFormat { message } => write!(f, "invalid format: {message}"),
            Self::InvalidKey {
                algorithm,
                expected_len,
                actual_len,
            } => write!(
                f,
                "invalid key for {algorithm:?}: expected {expected_len} bytes, got {actual_len}"
            ),
            Self::InvalidIv {
                expected_len,
                actual_len,
            } => write!(
                f,
                "invalid IV: expected {expected_len} bytes, got {actual_len}"
            ),
            Self::InvalidBlockSize { expected, actual } => write!(
                f,
                "invalid block-aligned length: expected multiple of {expected}, got {actual}"
            ),
            Self::Padding(e) => write!(f, "padding error: {e}"),
            Self::Decrypt { mode, reason } => write!(f, "{mode:?} decrypt failed: {reason}"),
            Self::MissingIv { mode } => write!(f, "IV required for {mode:?}"),
            Self::Regex(e) => write!(f, "regex error: {e}"),
            Self::Pipeline { step, message } => write!(f, "pipeline step '{step}': {message}"),
            Self::LengthMismatch { a_len, b_len } => {
                write!(f, "length mismatch: {a_len} vs {b_len} bytes")
            }
            Self::InsufficientData { needed, actual } => {
                write!(f, "insufficient data: need at least {needed} bytes, got {actual}")
            }
            Self::OracleFailed { reason } => write!(f, "oracle attack failed: {reason}"),
            Self::MessageTooLarge {
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "message too large for modulus: max ~{max_bytes} bytes, got {actual_bytes}"
            ),
            Self::Aead { reason } => write!(f, "aead error: {reason}"),
            Self::Signature { reason } => write!(f, "signature error: {reason}"),
            Self::Asn1 { message } => write!(f, "asn.1 error: {message}"),
            Self::Io(e) => write!(f, "io error: {e}"),
        }
    }
}

impl std::error::Error for CryptopalError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Padding(e) => Some(e),
            Self::Regex(e) => Some(e),
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<regex::Error> for CryptopalError {
    fn from(e: regex::Error) -> Self {
        Self::Regex(e)
    }
}

impl From<std::io::Error> for CryptopalError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<PaddingError> for CryptopalError {
    fn from(e: PaddingError) -> Self {
        Self::Padding(e)
    }
}
