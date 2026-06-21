use crate::hash::{self as hash_fn, HashAlgorithm};
use crate::types::ByteBuf;

pub mod poly1305;

/// HMAC variants backed by the hand-rolled hash implementations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacAlgorithm {
    HmacMd5,
    HmacSha1,
    HmacSha256,
}

impl MacAlgorithm {
    pub(crate) fn hash_algorithm(self) -> HashAlgorithm {
        match self {
            Self::HmacMd5 => HashAlgorithm::Md5,
            Self::HmacSha1 => HashAlgorithm::Sha1,
            Self::HmacSha256 => HashAlgorithm::Sha256,
        }
    }
}

impl std::str::FromStr for MacAlgorithm {
    type Err = crate::error::CryptopalError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "hmac-md5" | "md5" => Ok(Self::HmacMd5),
            "hmac-sha1" | "sha1" | "sha-1" => Ok(Self::HmacSha1),
            "hmac-sha256" | "sha256" | "sha-256" => Ok(Self::HmacSha256),
            _ => Err(crate::error::CryptopalError::InvalidFormat {
                message: format!("unknown MAC '{s}' — use hmac-md5, hmac-sha1, or hmac-sha256"),
            }),
        }
    }
}

/// Computes HMAC for the given algorithm, key, and message.
pub fn hmac(algorithm: MacAlgorithm, key: &[u8], data: &[u8]) -> ByteBuf {
    let hash_alg = algorithm.hash_algorithm();
    let block_size = hash_alg.block_size();
    let ipad_byte = 0x36u8;
    let opad_byte = 0x5cu8;

    let mut key_block = if key.len() > block_size {
        hash_fn::hash(hash_alg, key).into_vec()
    } else {
        key.to_vec()
    };
    key_block.resize(block_size, 0);

    let mut inner_pad = vec![0u8; block_size];
    let mut outer_pad = vec![0u8; block_size];
    for i in 0..block_size {
        inner_pad[i] = key_block[i] ^ ipad_byte;
        outer_pad[i] = key_block[i] ^ opad_byte;
    }

    let mut inner = inner_pad;
    inner.extend_from_slice(data);
    let inner_hash = hash_fn::hash(hash_alg, &inner);

    let mut outer = outer_pad;
    outer.extend_from_slice(inner_hash.as_bytes());
    hash_fn::hash(hash_alg, &outer)
}

/// Constant-time MAC comparison.
pub fn hmac_verify(algorithm: MacAlgorithm, key: &[u8], data: &[u8], tag: &[u8]) -> bool {
    let expected = hmac(algorithm, key, data);
    constant_time_eq(expected.as_bytes(), tag)
}

/// Compares two slices in constant time.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
