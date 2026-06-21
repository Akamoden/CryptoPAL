use num_bigint::BigUint;
use num_integer::Integer;
use num_traits::{One, Zero};

use crate::error::CryptopalError;

/// Returns true if `n` is probably prime (Miller–Rabin).
pub fn is_probably_prime(n: &BigUint, rounds: u32) -> bool {
    if n < &BigUint::from(2u32) {
        return false;
    }
    if n == &BigUint::from(2u32) || n == &BigUint::from(3u32) {
        return true;
    }
    if n.is_even() {
        return false;
    }

    let mut d = n - 1u32;
    let mut s = 0u32;
    while d.is_even() {
        d >>= 1;
        s += 1;
    }

    for _ in 0..rounds {
        let a = random_range_biguint(&BigUint::from(2u32), &(n - 1u32));
        let mut x = a.modpow(&d, n);
        if x == BigUint::one() || x == n - 1u32 {
            continue;
        }
        let mut composite = true;
        for _ in 1..s {
            x = x.modpow(&BigUint::from(2u32), n);
            if x == n - 1u32 {
                composite = false;
                break;
            }
        }
        if composite {
            return false;
        }
    }
    true
}

/// Generates a probable prime with the given bit length.
pub fn generate_prime(bits: u32) -> Result<BigUint, CryptopalError> {
    if bits < 16 {
        return Err(CryptopalError::InvalidFormat {
            message: "prime bit length must be >= 16".to_owned(),
        });
    }
    for _ in 0..10_000 {
        let p = random_odd_biguint(bits);
        if is_probably_prime(&p, 16) {
            return Ok(p);
        }
    }
    Err(CryptopalError::InvalidFormat {
        message: "failed to generate probable prime".to_owned(),
    })
}

fn random_odd_biguint(bits: u32) -> BigUint {
    let byte_len = bits.div_ceil(8) as usize;
    let mut bytes = vec![0u8; byte_len];
    rand::fill(&mut bytes);
    let mut n = BigUint::from_bytes_be(&bytes);
    n.set_bit(u64::from(bits - 1), true);
    n.set_bit(0, true);
    n
}

fn random_range_biguint(low: &BigUint, high: &BigUint) -> BigUint {
    let span = high - low;
    if span.is_zero() {
        return low.clone();
    }
    let byte_len = span.bits().div_ceil(8) as usize;
    loop {
        let mut bytes = vec![0u8; byte_len];
        rand::fill(&mut bytes);
        let candidate = BigUint::from_bytes_be(&bytes);
        if candidate <= span {
            return low + candidate;
        }
    }
}
