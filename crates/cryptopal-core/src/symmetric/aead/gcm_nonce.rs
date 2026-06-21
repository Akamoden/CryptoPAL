use std::collections::HashSet;

use crate::error::CryptopalError;
use crate::types::ByteBuf;

use super::{aes_gcm_decrypt, aes_gcm_encrypt, AesGcmParams};

/// Tracks `(key, nonce)` pairs used with AES-GCM to detect nonce reuse.
#[derive(Debug, Default)]
pub struct GcmNonceTracker {
    seen: HashSet<Vec<u8>>,
}

impl GcmNonceTracker {
    /// Creates an empty tracker.
    pub fn new() -> Self {
        Self::default()
    }

    /// Clears all recorded nonces.
    pub fn reset(&mut self) {
        self.seen.clear();
    }

    /// Returns the number of recorded `(key, nonce)` pairs.
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    /// Returns whether the tracker has recorded any nonces.
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }

    /// Records a `(key, nonce)` pair for encryption; errors on reuse.
    pub fn record_encrypt(&mut self, key: &[u8], nonce: &[u8; 12]) -> Result<(), CryptopalError> {
        if !self.seen.insert(key_nonce_id(key, nonce)) {
            return Err(CryptopalError::Aead {
                reason: "GCM nonce reuse detected for this key".to_owned(),
            });
        }
        Ok(())
    }

    /// Returns true if this `(key, nonce)` pair was already recorded.
    pub fn would_reuse(&self, key: &[u8], nonce: &[u8; 12]) -> bool {
        self.seen.contains(&key_nonce_id(key, nonce))
    }
}

fn key_nonce_id(key: &[u8], nonce: &[u8; 12]) -> Vec<u8> {
    let mut id = key.to_vec();
    id.extend_from_slice(nonce);
    id
}

/// Encrypts with AES-GCM after checking the tracker for nonce reuse.
pub fn aes_gcm_encrypt_tracked(
    tracker: &mut GcmNonceTracker,
    params: &AesGcmParams,
    plaintext: &[u8],
) -> Result<ByteBuf, CryptopalError> {
    tracker.record_encrypt(params.key.as_bytes(), &params.nonce)?;
    aes_gcm_encrypt(params, plaintext)
}

/// Decrypts AES-GCM and records the `(key, nonce)` pair (reuse still errors).
pub fn aes_gcm_decrypt_tracked(
    tracker: &mut GcmNonceTracker,
    params: &AesGcmParams,
    payload: &[u8],
) -> Result<ByteBuf, CryptopalError> {
    tracker.record_encrypt(params.key.as_bytes(), &params.nonce)?;
    aes_gcm_decrypt(params, payload)
}
