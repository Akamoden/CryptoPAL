//! Vulnerable oracle simulators for local Cryptopals-style labs.

use crate::error::CryptopalError;
use crate::oracle::{cbc_padding_oracle_decrypt, ecb_byte_at_a_time_decrypt};
use crate::padding::{pkcs7_pad, pkcs7_valid};
use crate::symmetric::{aes128_cbc_decrypt, aes128_ecb_encrypt, random_iv, PaddingMode};
use crate::types::{ByteBuf, Iv, Key, KeyAlgorithm};

const BLOCK: usize = 16;
const LAB_SUFFIX: &[u8] = b"CRYPTOPAL_ORACLE_SUFFIX";

/// AES-128-ECB lab oracle: encrypts `input || secret || suffix` (Cryptopals Set 2 #14).
#[derive(Debug, Clone)]
pub struct EcbLabOracle {
    key: Key,
    secret: Vec<u8>,
    suffix: Vec<u8>,
}

impl EcbLabOracle {
    /// Builds a lab oracle with a validated AES-128 key and hidden suffix bytes.
    pub fn new(key: Key, secret: &[u8], suffix: &[u8]) -> Result<Self, CryptopalError> {
        if key.algorithm() != KeyAlgorithm::Aes128 {
            return Err(CryptopalError::InvalidKey {
                algorithm: key.algorithm(),
                expected_len: 16,
                actual_len: key.as_bytes().len(),
            });
        }
        Ok(Self {
            key,
            secret: secret.to_vec(),
            suffix: suffix.to_vec(),
        })
    }

    /// Creates an oracle with a random AES-128 key and default suffix.
    pub fn random(secret: &[u8]) -> Result<Self, CryptopalError> {
        let mut key_bytes = [0u8; 16];
        rand::fill(&mut key_bytes);
        let key = Key::new(KeyAlgorithm::Aes128, &key_bytes)?;
        Self::new(key, secret, LAB_SUFFIX)
    }

    /// Returns the hidden secret (for lab verification).
    pub fn secret(&self) -> &[u8] {
        &self.secret
    }

    /// Encrypts attacker-controlled input prepended to the hidden suffix.
    pub fn encrypt(&self, input: &[u8]) -> Result<ByteBuf, CryptopalError> {
        let mut plaintext = Vec::with_capacity(input.len() + self.secret.len() + self.suffix.len());
        plaintext.extend_from_slice(input);
        plaintext.extend_from_slice(&self.secret);
        plaintext.extend_from_slice(&self.suffix);
        let padded = pkcs7_pad(&plaintext, BLOCK)?;
        aes128_ecb_encrypt(&self.key, padded.as_bytes(), PaddingMode::None)
    }

    /// Runs the byte-at-a-time ECB attack against this oracle.
    pub fn recover_secret(&self) -> Result<ByteBuf, CryptopalError> {
        ecb_byte_at_a_time_decrypt(BLOCK, self.secret.len(), |input| match self.encrypt(input) {
            Ok(buf) => buf.into_vec(),
            Err(_) => Vec::new(),
        })
    }
}

/// AES-128-CBC lab padding oracle (Cryptopals Set 2 #16 / Set 3 #17).
#[derive(Debug, Clone)]
pub struct CbcPaddingLabOracle {
    key: Key,
    secret: Vec<u8>,
}

impl CbcPaddingLabOracle {
    /// Builds a CBC padding oracle with a fixed key and appended secret.
    pub fn new(key: Key, secret: &[u8]) -> Result<Self, CryptopalError> {
        if key.algorithm() != KeyAlgorithm::Aes128 {
            return Err(CryptopalError::InvalidKey {
                algorithm: key.algorithm(),
                expected_len: 16,
                actual_len: key.as_bytes().len(),
            });
        }
        Ok(Self {
            key,
            secret: secret.to_vec(),
        })
    }

    /// Creates an oracle with a random AES-128 key.
    pub fn random(secret: &[u8]) -> Result<Self, CryptopalError> {
        let mut key_bytes = [0u8; 16];
        rand::fill(&mut key_bytes);
        let key = Key::new(KeyAlgorithm::Aes128, &key_bytes)?;
        Self::new(key, secret)
    }

    /// Returns the hidden secret (for lab verification).
    pub fn secret(&self) -> &[u8] {
        &self.secret
    }

    /// Encrypts `input || secret` under CBC with a random IV prepended to the output.
    pub fn encrypt(&self, input: &[u8]) -> Result<ByteBuf, CryptopalError> {
        let mut plaintext = Vec::with_capacity(input.len() + self.secret.len());
        plaintext.extend_from_slice(input);
        plaintext.extend_from_slice(&self.secret);
        let padded = pkcs7_pad(&plaintext, BLOCK)?;
        let iv = random_iv()?;
        let ct = crate::symmetric::aes128_cbc_encrypt(&self.key, &iv, padded.as_bytes(), PaddingMode::None)?;
        let mut out = iv.as_bytes().to_vec();
        out.extend_from_slice(ct.as_bytes());
        Ok(ByteBuf(out))
    }

    /// Returns whether PKCS#7 padding is valid after CBC decrypting `iv_and_ciphertext`.
    pub fn padding_valid(&self, iv_and_ciphertext: &[u8]) -> bool {
        Self::check_padding(&self.key, iv_and_ciphertext)
    }

    /// Runs the CBC padding oracle attack on a sample encryption of `user_prefix || secret`.
    pub fn recover_secret_with_prefix(&self, user_prefix: &[u8]) -> Result<ByteBuf, CryptopalError> {
        let sample = self.encrypt(user_prefix)?;
        let key = self.key.clone();
        let plaintext = cbc_padding_oracle_decrypt(sample.as_bytes(), BLOCK, move |msg| {
            Self::check_padding(&key, msg)
        })?;

        let expected_prefix = user_prefix;
        let pt = plaintext.as_bytes();
        if pt.len() < expected_prefix.len() + self.secret.len() {
            return Err(CryptopalError::OracleFailed {
                reason: "recovered plaintext shorter than expected".to_owned(),
            });
        }
        if &pt[..expected_prefix.len()] != expected_prefix {
            return Err(CryptopalError::OracleFailed {
                reason: "recovered prefix mismatch".to_owned(),
            });
        }
        let start = expected_prefix.len();
        Ok(ByteBuf(pt[start..start + self.secret.len()].to_vec()))
    }

    fn check_padding(key: &Key, iv_and_ciphertext: &[u8]) -> bool {
        if iv_and_ciphertext.len() < BLOCK * 2 || !iv_and_ciphertext.len().is_multiple_of(BLOCK) {
            return false;
        }
        let iv = match Iv::from_slice(&iv_and_ciphertext[..BLOCK]) {
            Ok(v) => v,
            Err(_) => return false,
        };
        let ct = &iv_and_ciphertext[BLOCK..];
        match aes128_cbc_decrypt(key, &iv, ct, PaddingMode::None) {
            Ok(pt) => pkcs7_valid(pt.as_bytes(), BLOCK),
            Err(_) => false,
        }
    }
}
