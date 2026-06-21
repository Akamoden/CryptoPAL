use crate::error::CryptopalError;
use crate::types::{ByteBuf, Key, KeyAlgorithm};
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes128Gcm, Aes256Gcm, Nonce,
};

/// Parameters for AES-GCM encrypt/decrypt.
#[derive(Debug, Clone)]
pub struct AesGcmParams {
    pub key: Key,
    pub nonce: [u8; 12],
    pub aad: Vec<u8>,
}

/// Encrypts with AES-GCM. Returns `nonce || ciphertext || tag`.
pub fn aes_gcm_encrypt(params: &AesGcmParams, plaintext: &[u8]) -> Result<ByteBuf, CryptopalError> {
    let ct = dispatch(params, plaintext, true)?;
    let mut out = params.nonce.to_vec();
    out.extend_from_slice(ct.as_bytes());
    Ok(ByteBuf::from(out))
}

/// Decrypts AES-GCM payload formatted as `nonce || ciphertext || tag`.
pub fn aes_gcm_decrypt(params: &AesGcmParams, payload: &[u8]) -> Result<ByteBuf, CryptopalError> {
    if payload.len() < 12 + 16 {
        return Err(CryptopalError::Aead {
            reason: "payload too short for nonce + tag".to_owned(),
        });
    }
    let (nonce_bytes, rest) = payload.split_at(12);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(nonce_bytes);
    let mut p = params.clone();
    p.nonce = nonce;
    dispatch(&p, rest, false)
}

fn dispatch(params: &AesGcmParams, data: &[u8], encrypt: bool) -> Result<ByteBuf, CryptopalError> {
    let payload = Payload {
        msg: data,
        aad: &params.aad,
    };
    match params.key.algorithm() {
        KeyAlgorithm::Aes128 => {
            let cipher = Aes128Gcm::new_from_slice(params.key.as_bytes()).map_err(|e| {
                CryptopalError::Aead {
                    reason: e.to_string(),
                }
            })?;
            let nonce = Nonce::from_slice(&params.nonce);
            if encrypt {
                cipher
                    .encrypt(nonce, payload)
                    .map(ByteBuf::from)
                    .map_err(map_aead_err)
            } else {
                cipher
                    .decrypt(nonce, payload)
                    .map(ByteBuf::from)
                    .map_err(map_aead_err)
            }
        }
        KeyAlgorithm::Aes256 => {
            let cipher = Aes256Gcm::new_from_slice(params.key.as_bytes()).map_err(|e| {
                CryptopalError::Aead {
                    reason: e.to_string(),
                }
            })?;
            let nonce = Nonce::from_slice(&params.nonce);
            if encrypt {
                cipher
                    .encrypt(nonce, payload)
                    .map(ByteBuf::from)
                    .map_err(map_aead_err)
            } else {
                cipher
                    .decrypt(nonce, payload)
                    .map(ByteBuf::from)
                    .map_err(map_aead_err)
            }
        }
        _ => Err(CryptopalError::InvalidKey {
            algorithm: params.key.algorithm(),
            expected_len: 16,
            actual_len: params.key.as_bytes().len(),
        }),
    }
}

fn map_aead_err(e: aes_gcm::aead::Error) -> CryptopalError {
    CryptopalError::Aead {
        reason: e.to_string(),
    }
}
