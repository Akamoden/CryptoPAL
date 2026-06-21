use crate::error::CryptopalError;
use num_bigint::{BigInt, BigUint, Sign};
use num_integer::Integer;
use num_traits::{One, Zero};

/// Parses a big integer from a hex string (optional `0x` prefix).
pub fn parse_hex(s: &str) -> Result<BigUint, CryptopalError> {
    let s = s.trim().trim_start_matches("0x");
    if s.is_empty() {
        return Err(CryptopalError::InvalidFormat {
            message: "empty big integer hex".to_owned(),
        });
    }
    BigUint::parse_bytes(s.as_bytes(), 16).ok_or(CryptopalError::InvalidHex {
        message: format!("invalid big integer hex: {s}"),
    })
}

/// Encodes a big integer as lowercase hex without prefix.
pub fn to_hex(n: &BigUint) -> String {
    n.to_str_radix(16)
}

/// Computes `(base^exp) mod modulus`.
pub fn modexp(base: &BigUint, exp: &BigUint, modulus: &BigUint) -> BigUint {
    base.modpow(exp, modulus)
}

/// Computes the modular inverse of `a` modulo `m`.
pub fn modinv(a: &BigUint, m: &BigUint) -> Result<BigUint, CryptopalError> {
    if m.is_zero() {
        return Err(CryptopalError::InvalidFormat {
            message: "modulus must be non-zero".to_owned(),
        });
    }
    let a = BigInt::from(a.clone());
    let m = BigInt::from(m.clone());
    let (g, x, _) = extended_gcd(a.clone(), m.clone());
    if g != BigInt::one() {
        return Err(CryptopalError::InvalidFormat {
            message: "modular inverse does not exist".to_owned(),
        });
    }
    let mut x = x % &m;
    if x.sign() == Sign::Minus {
        x += m;
    }
    x.to_biguint().ok_or(CryptopalError::InvalidFormat {
        message: "negative inverse result".to_owned(),
    })
}

/// Greatest common divisor.
pub fn gcd(a: &BigUint, b: &BigUint) -> BigUint {
    a.gcd(b)
}

/// Converts big-endian bytes to a big integer (OS2IP).
pub fn bytes_to_biguint(data: &[u8]) -> BigUint {
    BigUint::from_bytes_be(data)
}

/// Converts a big integer to the minimal big-endian byte representation (I2OSP).
pub fn biguint_to_bytes(n: &BigUint) -> Vec<u8> {
    n.to_bytes_be()
}

fn extended_gcd(a: BigInt, b: BigInt) -> (BigInt, BigInt, BigInt) {
    if a.is_zero() {
        return (b, BigInt::zero(), BigInt::one());
    }
    let a_for_div = a.clone();
    let (g, x1, y1) = extended_gcd(b.clone() % a.clone(), a);
    let x = y1 - (b / a_for_div) * x1.clone();
    let y = x1;
    (g, x, y)
}
