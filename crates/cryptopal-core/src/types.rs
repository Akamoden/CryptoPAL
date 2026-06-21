use crate::error::CryptopalError;

/// Owned byte payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ByteBuf(pub Vec<u8>);

impl ByteBuf {
    /// Wraps a byte slice into an owned buffer.
    pub fn from_slice(data: &[u8]) -> Self {
        Self(data.to_vec())
    }

    /// Borrows the underlying bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Consumes the wrapper and returns the inner vector.
    pub fn into_vec(self) -> Vec<u8> {
        self.0
    }
}

impl From<Vec<u8>> for ByteBuf {
    fn from(v: Vec<u8>) -> Self {
        Self(v)
    }
}

impl AsRef<[u8]> for ByteBuf {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// Supported key algorithms and their length rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyAlgorithm {
    Aes128,
    Aes256,
    XorRepeating,
}

impl KeyAlgorithm {
    /// Expected key length in bytes, if fixed. `None` for variable-length keys.
    pub fn expected_len(self) -> Option<usize> {
        match self {
            Self::Aes128 => Some(16),
            Self::Aes256 => Some(32),
            Self::XorRepeating => None,
        }
    }
}

/// Validated key material bound to an algorithm.
#[derive(Debug, Clone)]
pub struct Key {
    algorithm: KeyAlgorithm,
    bytes: Vec<u8>,
}

impl Key {
    /// Constructs a key, validating length for fixed-size algorithms.
    ///
    /// Returns [`CryptopalError::InvalidKey`] when length is wrong or empty for XOR.
    pub fn new(algorithm: KeyAlgorithm, bytes: &[u8]) -> Result<Self, CryptopalError> {
        if algorithm == KeyAlgorithm::XorRepeating && bytes.is_empty() {
            return Err(CryptopalError::InvalidKey {
                algorithm,
                expected_len: 1,
                actual_len: 0,
            });
        }
        if let Some(expected) = algorithm.expected_len()
            && bytes.len() != expected
        {
            return Err(CryptopalError::InvalidKey {
                algorithm,
                expected_len: expected,
                actual_len: bytes.len(),
            });
        }
        Ok(Self {
            algorithm,
            bytes: bytes.to_vec(),
        })
    }

    /// Algorithm this key was validated for.
    pub fn algorithm(&self) -> KeyAlgorithm {
        self.algorithm
    }

    /// Raw key bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// 16-byte initialization vector for AES-CBC/CTR.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Iv([u8; 16]);

impl Iv {
    /// Parses exactly 16 bytes into an IV.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CryptopalError> {
        if bytes.len() != 16 {
            return Err(CryptopalError::InvalidIv {
                expected_len: 16,
                actual_len: bytes.len(),
            });
        }
        let mut arr = [0u8; 16];
        arr.copy_from_slice(bytes);
        Ok(Self(arr))
    }

    /// Borrows the 16-byte IV array.
    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

/// English/frequency heuristic score (higher = more English-like).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Score(f64);

impl Score {
    /// Wraps a raw score value.
    pub fn new(value: f64) -> Self {
        Self(value)
    }

    /// Returns the underlying score.
    pub fn value(self) -> f64 {
        self.0
    }
}
