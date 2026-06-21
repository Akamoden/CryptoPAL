use crate::asymmetric::math::{self, bytes_to_biguint, biguint_to_bytes, modexp, modinv};
use crate::error::CryptopalError;
use crate::types::ByteBuf;
use num_bigint::BigUint;
use num_traits::{One, Zero};

/// RSA public key material `(n, e)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RsaPublicKey {
    pub n: BigUint,
    pub e: BigUint,
}

/// RSA private key material `(n, d, e)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RsaPrivateKey {
    pub n: BigUint,
    pub d: BigUint,
    pub e: BigUint,
}

/// RSA key pair for teaching/raw RSA (no padding).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RsaKeyPair {
    pub public: RsaPublicKey,
    pub private: RsaPrivateKey,
}

/// Builds an RSA key pair from primes `p`, `q`, and public exponent `e`.
pub fn rsa_from_primes(p: &BigUint, q: &BigUint, e: u64) -> Result<RsaKeyPair, CryptopalError> {
    if p.is_zero() || q.is_zero() {
        return Err(CryptopalError::InvalidFormat {
            message: "primes must be non-zero".to_owned(),
        });
    }
    let e = BigUint::from(e);
    let phi = (p - 1u32) * (q - 1u32);
    if math::gcd(&e, &phi) != BigUint::one() {
        return Err(CryptopalError::InvalidFormat {
            message: "e must be coprime to (p-1)(q-1)".to_owned(),
        });
    }
    let n = p * q;
    let d = modinv(&e, &phi)?;
    Ok(RsaKeyPair {
        public: RsaPublicKey {
            n: n.clone(),
            e: e.clone(),
        },
        private: RsaPrivateKey { n, d, e },
    })
}

/// Raw RSA encryption: `c = m^e mod n`. Message must be numerically less than `n`.
pub fn rsa_encrypt(public: &RsaPublicKey, plaintext: &[u8]) -> Result<ByteBuf, CryptopalError> {
    let m = bytes_to_biguint(plaintext);
    if m >= public.n {
        return Err(CryptopalError::MessageTooLarge {
            max_bytes: public.n.bits() as usize / 8,
            actual_bytes: plaintext.len(),
        });
    }
    let c = modexp(&m, &public.e, &public.n);
    Ok(ByteBuf(biguint_to_bytes(&c)))
}

/// Raw RSA decryption: `m = c^d mod n`.
pub fn rsa_decrypt(private: &RsaPrivateKey, ciphertext: &[u8]) -> Result<ByteBuf, CryptopalError> {
    let c = bytes_to_biguint(ciphertext);
    if c >= private.n {
        return Err(CryptopalError::InvalidFormat {
            message: "ciphertext integer >= modulus".to_owned(),
        });
    }
    let m = modexp(&c, &private.d, &private.n);
    Ok(ByteBuf(biguint_to_bytes(&m)))
}

/// Generated RSA key material including prime factors (needed for PKCS#1 DER).
#[derive(Debug, Clone)]
pub struct RsaGeneratedKey {
    pub pair: RsaKeyPair,
    pub p: BigUint,
    pub q: BigUint,
}

/// Generates an RSA key pair of approximately `bits` bits.
pub fn rsa_generate(bits: u32, e: u64) -> Result<RsaGeneratedKey, CryptopalError> {
    if bits < 64 {
        return Err(CryptopalError::InvalidFormat {
            message: "RSA modulus bit length must be >= 64".to_owned(),
        });
    }
    let half = bits / 2;
    loop {
        let p = crate::asymmetric::primes::generate_prime(half)?;
        let q = crate::asymmetric::primes::generate_prime(bits - half)?;
        if p == q {
            continue;
        }
        if let Ok(pair) = rsa_from_primes(&p, &q, e) {
            return Ok(RsaGeneratedKey { pair, p, q });
        }
    }
}
