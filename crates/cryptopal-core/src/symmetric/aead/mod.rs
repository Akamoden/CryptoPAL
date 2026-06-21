mod aes_gcm_impl;
mod chacha20_poly1305_impl;
mod gcm_nonce;

pub use aes_gcm_impl::{aes_gcm_decrypt, aes_gcm_encrypt, AesGcmParams};
pub use gcm_nonce::{
    aes_gcm_decrypt_tracked, aes_gcm_encrypt_tracked, GcmNonceTracker,
};
pub use chacha20_poly1305_impl::{
    chacha20_poly1305_decrypt, chacha20_poly1305_encrypt, ChaCha20Poly1305Params,
};

use crate::types::KeyAlgorithm;

/// AEAD algorithm selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AeadAlgorithm {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl std::str::FromStr for AeadAlgorithm {
    type Err = crate::error::CryptopalError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "aes128-gcm" | "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "aes256-gcm" | "aes-256-gcm" => Ok(Self::Aes256Gcm),
            "chacha20-poly1305" | "chacha" => Ok(Self::ChaCha20Poly1305),
            _ => Err(crate::error::CryptopalError::InvalidFormat {
                message: format!(
                    "unknown AEAD '{s}' — use aes128-gcm, aes256-gcm, or chacha20-poly1305"
                ),
            }),
        }
    }
}

impl AeadAlgorithm {
    /// Maps to symmetric key algorithm when applicable.
    pub fn key_algorithm(self) -> Option<KeyAlgorithm> {
        match self {
            Self::Aes128Gcm => Some(KeyAlgorithm::Aes128),
            Self::Aes256Gcm => Some(KeyAlgorithm::Aes256),
            Self::ChaCha20Poly1305 => None,
        }
    }

    /// Nonce length in bytes.
    pub fn nonce_len(self) -> usize {
        match self {
            Self::Aes128Gcm | Self::Aes256Gcm => 12,
            Self::ChaCha20Poly1305 => 12,
        }
    }

    /// Authentication tag length in bytes.
    pub fn tag_len(self) -> usize {
        16
    }
}
