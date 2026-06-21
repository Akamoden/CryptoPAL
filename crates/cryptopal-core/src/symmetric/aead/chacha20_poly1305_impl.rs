use crate::error::CryptopalError;
use crate::mac::{constant_time_eq, poly1305};
use crate::types::ByteBuf;
use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use chacha20::ChaCha20;
/// Parameters for ChaCha20-Poly1305 (RFC 8439) using hand-rolled Poly1305.
#[derive(Debug, Clone)]
pub struct ChaCha20Poly1305Params {
    pub key: [u8; 32],
    pub nonce: [u8; 12],
    pub aad: Vec<u8>,
}

/// Encrypts with ChaCha20-Poly1305. Returns `nonce || ciphertext || tag`.
pub fn chacha20_poly1305_encrypt(
    params: &ChaCha20Poly1305Params,
    plaintext: &[u8],
) -> Result<ByteBuf, CryptopalError> {
    let mut ciphertext = plaintext.to_vec();
    chacha20_crypt(&params.key, &params.nonce, 1, &mut ciphertext);

    let poly_key = chacha20_block_zero(&params.key, &params.nonce);
    let mut poly_key_arr = [0u8; 32];
    poly_key_arr.copy_from_slice(&poly_key[..32]);
    let tag = compute_tag(&poly_key_arr, &params.aad, &ciphertext);

    let mut out = params.nonce.to_vec();
    out.extend_from_slice(&ciphertext);
    out.extend_from_slice(&tag);
    Ok(ByteBuf::from(out))
}

/// Decrypts payload formatted as `nonce || ciphertext || tag`.
pub fn chacha20_poly1305_decrypt(
    params: &ChaCha20Poly1305Params,
    payload: &[u8],
) -> Result<ByteBuf, CryptopalError> {
    if payload.len() < 12 + 16 {
        return Err(CryptopalError::Aead {
            reason: "payload too short for nonce + tag".to_owned(),
        });
    }
    let (nonce_bytes, rest) = payload.split_at(12);
    if rest.len() < 16 {
        return Err(CryptopalError::Aead {
            reason: "missing authentication tag".to_owned(),
        });
    }
    let (ciphertext, tag_bytes) = rest.split_at(rest.len() - 16);
    let mut tag = [0u8; 16];
    tag.copy_from_slice(tag_bytes);

    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(nonce_bytes);

    let poly_key = chacha20_block_zero(&params.key, &nonce);
    let mut poly_key_arr = [0u8; 32];
    poly_key_arr.copy_from_slice(&poly_key[..32]);
    let expected = compute_tag(&poly_key_arr, &params.aad, ciphertext);
    if !constant_time_eq(&expected, &tag) {
        return Err(CryptopalError::Aead {
            reason: "Poly1305 tag mismatch".to_owned(),
        });
    }

    let mut plain = ciphertext.to_vec();
    chacha20_crypt(&params.key, &nonce, 1, &mut plain);
    Ok(ByteBuf::from(plain))
}

fn chacha20_block_zero(key: &[u8; 32], nonce: &[u8; 12]) -> [u8; 64] {
    let mut out = [0u8; 64];
    chacha20_crypt(key, nonce, 0, &mut out);
    out
}

fn chacha20_crypt(key: &[u8; 32], nonce: &[u8; 12], block_counter: u32, data: &mut [u8]) {
    let mut cipher = ChaCha20::new(key.into(), nonce.into());
    if block_counter > 0 {
        cipher.seek(64 * u64::from(block_counter));
    }
    cipher.apply_keystream(data);
}

fn compute_tag(poly_key: &[u8; 32], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let mut mac_data = Vec::new();
    mac_data.extend_from_slice(aad);
    pad16(&mut mac_data);
    mac_data.extend_from_slice(ciphertext);
    pad16(&mut mac_data);
    mac_data.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    mac_data.extend_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    poly1305::poly1305_mac(&mac_data, poly_key)
}

fn pad16(buf: &mut Vec<u8>) {
    let rem = buf.len() % 16;
    if rem != 0 {
        buf.extend(std::iter::repeat_n(0u8, 16 - rem));
    }
}
