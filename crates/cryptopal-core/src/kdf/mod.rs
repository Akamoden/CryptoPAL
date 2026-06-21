mod password;
use crate::error::CryptopalError;
use crate::hash::HashAlgorithm;
use crate::mac::{self, MacAlgorithm};
use crate::types::ByteBuf;

/// Derives key material with PBKDF2-HMAC-SHA256 (RFC 2898 / 8018).
pub fn pbkdf2_hmac_sha256(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    dk_len: usize,
) -> Result<ByteBuf, CryptopalError> {
    pbkdf2(MacAlgorithm::HmacSha256, password, salt, iterations, dk_len)
}

/// Derives key material with PBKDF2-HMAC-SHA1 (RFC 6070 test vectors).
pub fn pbkdf2_hmac_sha1(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    dk_len: usize,
) -> Result<ByteBuf, CryptopalError> {
    pbkdf2(MacAlgorithm::HmacSha1, password, salt, iterations, dk_len)
}

fn pbkdf2(
    algorithm: MacAlgorithm,
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    dk_len: usize,
) -> Result<ByteBuf, CryptopalError> {
    if iterations == 0 {
        return Err(CryptopalError::InvalidFormat {
            message: "PBKDF2 iterations must be >= 1".to_owned(),
        });
    }
    if dk_len == 0 {
        return Err(CryptopalError::InvalidFormat {
            message: "PBKDF2 dk_len must be >= 1".to_owned(),
        });
    }

    let h_len = algorithm.hash_algorithm().digest_len();
    let blocks = dk_len.div_ceil(h_len);
    let mut out = Vec::with_capacity(dk_len);

    for block in 1..=blocks {
        let mut u = pbkdf2_block(algorithm, password, salt, block as u32)?;
        let mut block_out = u.clone();
        for _ in 1..iterations {
            u = mac::hmac(algorithm, password, &u).into_vec();
            for (acc, val) in block_out.iter_mut().zip(u.iter()) {
                *acc ^= val;
            }
        }
        out.extend_from_slice(&block_out);
    }

    out.truncate(dk_len);
    Ok(ByteBuf::from(out))
}

fn pbkdf2_block(
    algorithm: MacAlgorithm,
    password: &[u8],
    salt: &[u8],
    block_index: u32,
) -> Result<Vec<u8>, CryptopalError> {
    let mut salt_block = salt.to_vec();
    salt_block.extend_from_slice(&block_index.to_be_bytes());
    Ok(mac::hmac(algorithm, password, &salt_block).into_vec())
}
/// HKDF-Extract (RFC 5869) using HMAC-SHA256.
pub fn hkdf_extract(salt: Option<&[u8]>, ikm: &[u8]) -> ByteBuf {
    let salt = salt.unwrap_or(&[0u8; 32]);
    mac::hmac(MacAlgorithm::HmacSha256, salt, ikm)
}

/// HKDF-Expand (RFC 5869) using HMAC-SHA256.
pub fn hkdf_expand(prk: &[u8], info: &[u8], length: usize) -> Result<ByteBuf, CryptopalError> {
    if length == 0 {
        return Err(CryptopalError::InvalidFormat {
            message: "HKDF length must be >= 1".to_owned(),
        });
    }
    let hash_len = HashAlgorithm::Sha256.digest_len();
    let max_blocks = 255usize;
    if length > hash_len * max_blocks {
        return Err(CryptopalError::InvalidFormat {
            message: format!("HKDF length {length} exceeds maximum {max}", max = hash_len * max_blocks),
        });
    }

    let blocks = length.div_ceil(hash_len);
    let mut okm = Vec::with_capacity(length);
    let mut t_prev = Vec::new();

    for i in 1..=blocks {
        let mut input = t_prev;
        input.extend_from_slice(info);
        input.push(i as u8);
        t_prev = mac::hmac(MacAlgorithm::HmacSha256, prk, &input).into_vec();
        okm.extend_from_slice(&t_prev);
    }

    okm.truncate(length);
    Ok(ByteBuf::from(okm))
}

/// Full HKDF (extract then expand) with HMAC-SHA256.
pub fn hkdf_sha256(
    salt: Option<&[u8]>,
    ikm: &[u8],
    info: &[u8],
    length: usize,
) -> Result<ByteBuf, CryptopalError> {
    let prk = hkdf_extract(salt, ikm);
    hkdf_expand(prk.as_bytes(), info, length)
}

pub use password::{argon2id_derive, scrypt_derive, Argon2Params, ScryptCost};
