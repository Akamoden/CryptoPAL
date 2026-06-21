//! AES block cipher modes using crate primitives.

pub mod aead;
mod aes_impl;

pub use aead::{
    aes_gcm_decrypt, aes_gcm_encrypt, aes_gcm_decrypt_tracked, aes_gcm_encrypt_tracked,
    chacha20_poly1305_decrypt, chacha20_poly1305_encrypt, AeadAlgorithm, AesGcmParams,
    ChaCha20Poly1305Params, GcmNonceTracker,
};
pub use aes_impl::{
    aes128_cbc_decrypt, aes128_cbc_encrypt, aes128_ctr_crypt, aes128_ecb_decrypt,
    aes128_ecb_encrypt, aes256_cbc_decrypt, aes256_cbc_encrypt, aes256_ctr_crypt,
    aes256_ecb_decrypt, aes256_ecb_encrypt, aes_block, random_iv,
};

use crate::types::{Iv, Key};

/// Block cipher mode of operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BlockMode {
    Ecb,
    Cbc,
    Ctr,
}

/// Encrypt or decrypt direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CipherDirection {
    Encrypt,
    Decrypt,
}

/// Padding applied before/after block operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaddingMode {
    None,
    Pkcs7,
}

/// Parameters for AES block operations.
#[derive(Debug, Clone)]
pub struct AesBlockParams {
    pub key: Key,
    pub mode: BlockMode,
    pub iv: Option<Iv>,
    pub padding: PaddingMode,
}
