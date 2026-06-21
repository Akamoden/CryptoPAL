use crate::asymmetric::math::{modexp, parse_hex, to_hex};
use crate::error::CryptopalError;
use num_bigint::BigUint;
use rand::Rng;

/// Diffie-Hellman domain parameters `(p, g)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DhParams {
    pub p: BigUint,
    pub g: BigUint,
}

impl DhParams {
    /// Parses `p` and `g` from hex strings.
    pub fn from_hex(p: &str, g: &str) -> Result<Self, CryptopalError> {
        Ok(Self {
            p: parse_hex(p)?,
            g: parse_hex(g)?,
        })
    }
}

/// Generates a random private key in `[2, p-2]`.
pub fn dh_random_private(p: &BigUint) -> Result<BigUint, CryptopalError> {
    if p <= &BigUint::from(3u32) {
        return Err(CryptopalError::InvalidFormat {
            message: "p must be greater than 3".to_owned(),
        });
    }
    let byte_len = p.bits() as usize / 8 + 1;
    loop {
        let mut bytes = vec![0u8; byte_len];
        rand::rng().fill_bytes(&mut bytes);
        let candidate = BigUint::from_bytes_be(&bytes) % p;
        if candidate >= BigUint::from(2u32) {
            return Ok(candidate);
        }
    }
}

/// Computes public value `g^private mod p`.
pub fn dh_public(params: &DhParams, private: &BigUint) -> BigUint {
    modexp(&params.g, private, &params.p)
}

/// Computes shared secret `peer_public^private mod p`.
pub fn dh_shared(params: &DhParams, private: &BigUint, peer_public: &BigUint) -> BigUint {
    modexp(peer_public, private, &params.p)
}

/// Formats a DH shared secret as hex.
pub fn dh_shared_hex(params: &DhParams, private: &BigUint, peer_public: &BigUint) -> String {
    to_hex(&dh_shared(params, private, peer_public))
}
