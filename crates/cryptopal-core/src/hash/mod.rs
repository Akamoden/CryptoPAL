mod md5;
mod sha1;
mod sha256;

use crate::encoding;
use crate::types::ByteBuf;

/// Supported hash algorithms (all hand-rolled implementations).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlgorithm {
    Md5,
    Sha1,
    Sha256,
}

impl std::str::FromStr for HashAlgorithm {
    type Err = crate::error::CryptopalError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "md5" => Ok(Self::Md5),
            "sha1" | "sha-1" => Ok(Self::Sha1),
            "sha256" | "sha-256" => Ok(Self::Sha256),
            _ => Err(crate::error::CryptopalError::InvalidFormat {
                message: format!("unknown hash '{s}' — use md5, sha1, or sha256"),
            }),
        }
    }
}

impl HashAlgorithm {
    /// Block size in bytes used by the Merkle–Damgård construction (and HMAC).
    pub fn block_size(self) -> usize {
        match self {
            Self::Md5 | Self::Sha1 | Self::Sha256 => 64,
        }
    }

    /// Digest length in bytes.
    pub fn digest_len(self) -> usize {
        match self {
            Self::Md5 => 16,
            Self::Sha1 => 20,
            Self::Sha256 => 32,
        }
    }
}

/// Computes a message digest.
pub fn hash(algorithm: HashAlgorithm, data: &[u8]) -> ByteBuf {
    let digest = match algorithm {
        HashAlgorithm::Md5 => md5::digest(data),
        HashAlgorithm::Sha1 => sha1::digest(data),
        HashAlgorithm::Sha256 => sha256::digest(data),
    };
    ByteBuf::from(digest)
}

/// Computes a digest and returns lowercase hex.
pub fn hash_hex(algorithm: HashAlgorithm, data: &[u8]) -> String {
    encoding::hex_encode(hash(algorithm, data).as_bytes())
}
