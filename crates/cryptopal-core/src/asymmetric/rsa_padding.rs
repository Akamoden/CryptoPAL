use crate::asymmetric::math::{bytes_to_biguint, biguint_to_bytes, modexp};
use crate::asymmetric::{RsaPrivateKey, RsaPublicKey};
use crate::error::CryptopalError;
use crate::hash::{self, HashAlgorithm};
use crate::types::ByteBuf;
use num_bigint::BigUint;

const HASH_LEN: usize = 32;

/// Encrypts with RSA-OAEP (SHA-256, empty label).
pub fn rsa_oaep_encrypt(public: &RsaPublicKey, plaintext: &[u8]) -> Result<ByteBuf, CryptopalError> {
    let k = key_bytes(public.n.bits());
    if plaintext.len() + 2 * HASH_LEN + 2 > k {
        return Err(CryptopalError::MessageTooLarge {
            max_bytes: k.saturating_sub(2 * HASH_LEN + 2),
            actual_bytes: plaintext.len(),
        });
    }
    let em = oaep_encode(plaintext, k, &[])?;
    rsa_raw_encrypt(public, &em)
}

/// Decrypts RSA-OAEP (SHA-256, empty label).
pub fn rsa_oaep_decrypt(private: &RsaPrivateKey, ciphertext: &[u8]) -> Result<ByteBuf, CryptopalError> {
    let k = key_bytes(private.n.bits());
    let em = rsa_raw_decrypt(private, ciphertext)?;
    oaep_decode(em.as_bytes(), k, &[])
}

/// Signs with RSA-PSS (SHA-256).
pub fn rsa_pss_sign(private: &RsaPrivateKey, message: &[u8]) -> Result<ByteBuf, CryptopalError> {
    let k = key_bytes(private.n.bits());
    let em = pss_encode(message, k * 8 - 1, HASH_LEN)?;
    let m = bytes_to_biguint(&em);
    let s = modexp(&m, &private.d, &private.n);
    Ok(ByteBuf(biguint_to_bytes(&s)))
}

/// Verifies RSA-PSS (SHA-256).
pub fn rsa_pss_verify(
    public: &RsaPublicKey,
    message: &[u8],
    signature: &[u8],
) -> Result<(), CryptopalError> {
    let k = key_bytes(public.n.bits());
    let c = bytes_to_biguint(signature);
    if c >= public.n {
        return Err(CryptopalError::Signature {
            reason: "signature integer >= modulus".to_owned(),
        });
    }
    let m = modexp(&c, &public.e, &public.n);
    let em = biguint_to_fixed(&m, k);
    pss_verify(message, &em, k * 8 - 1, HASH_LEN)
}

fn rsa_raw_encrypt(public: &RsaPublicKey, em: &[u8]) -> Result<ByteBuf, CryptopalError> {
    let m = bytes_to_biguint(em);
    if m >= public.n {
        return Err(CryptopalError::InvalidFormat {
            message: "encoded message >= modulus".to_owned(),
        });
    }
    let c = modexp(&m, &public.e, &public.n);
    Ok(ByteBuf(biguint_to_bytes(&c)))
}

fn rsa_raw_decrypt_with_d(private: &RsaPrivateKey, ciphertext: &[u8]) -> Result<Vec<u8>, CryptopalError> {
    let c = bytes_to_biguint(ciphertext);
    if c >= private.n {
        return Err(CryptopalError::InvalidFormat {
            message: "ciphertext integer >= modulus".to_owned(),
        });
    }
    let m = modexp(&c, &private.d, &private.n);
    let k = key_bytes(private.n.bits());
    Ok(biguint_to_fixed(&m, k))
}

fn rsa_raw_decrypt(private: &RsaPrivateKey, ciphertext: &[u8]) -> Result<ByteBuf, CryptopalError> {
    Ok(ByteBuf(rsa_raw_decrypt_with_d(private, ciphertext)?))
}

fn oaep_encode(message: &[u8], k: usize, label: &[u8]) -> Result<Vec<u8>, CryptopalError> {
    let l_hash = hash::hash(HashAlgorithm::Sha256, label);
    let ps_len = k - message.len() - 2 * HASH_LEN - 2;
    if ps_len > k {
        return Err(CryptopalError::MessageTooLarge {
            max_bytes: k,
            actual_bytes: message.len(),
        });
    }
    let mut db = Vec::with_capacity(k);
    db.extend_from_slice(l_hash.as_bytes());
    db.extend(std::iter::repeat_n(0u8, ps_len));
    db.push(0x01);
    db.extend_from_slice(message);

    let mut seed = [0u8; HASH_LEN];
    rand::fill(&mut seed);

    let db_mask = mgf1_sha256(&seed, k - HASH_LEN - 1);
    let masked_db: Vec<u8> = db.iter().zip(db_mask.iter()).map(|(a, b)| a ^ b).collect();
    let seed_mask = mgf1_sha256(&masked_db, HASH_LEN);
    let masked_seed: Vec<u8> = seed.iter().zip(seed_mask.iter()).map(|(a, b)| a ^ b).collect();

    let mut em = Vec::with_capacity(k);
    em.push(0x00);
    em.extend_from_slice(&masked_seed);
    em.extend(masked_db);
    Ok(em)
}

fn oaep_decode(em: &[u8], k: usize, label: &[u8]) -> Result<ByteBuf, CryptopalError> {
    if em.len() != k || em[0] != 0x00 {
        return Err(CryptopalError::InvalidFormat {
            message: "invalid OAEP encoding".to_owned(),
        });
    }
    let masked_seed = &em[1..=HASH_LEN];
    let masked_db = &em[HASH_LEN + 1..];
    let seed_mask = mgf1_sha256(masked_db, HASH_LEN);
    let seed: Vec<u8> = masked_seed
        .iter()
        .zip(seed_mask.iter())
        .map(|(a, b)| a ^ b)
        .collect();
    let db_mask = mgf1_sha256(&seed, masked_db.len());
    let db: Vec<u8> = masked_db
        .iter()
        .zip(db_mask.iter())
        .map(|(a, b)| a ^ b)
        .collect();

    let l_hash = hash::hash(HashAlgorithm::Sha256, label);
    if db[..HASH_LEN] != *l_hash.as_bytes() {
        return Err(CryptopalError::InvalidFormat {
            message: "OAEP label hash mismatch".to_owned(),
        });
    }
    let sep = db[HASH_LEN..]
        .iter()
        .position(|&b| b == 0x01)
        .ok_or(CryptopalError::InvalidFormat {
            message: "OAEP separator not found".to_owned(),
        })?;
    if db[HASH_LEN..HASH_LEN + sep].iter().any(|&b| b != 0) {
        return Err(CryptopalError::InvalidFormat {
            message: "invalid OAEP padding".to_owned(),
        });
    }
    Ok(ByteBuf::from(db[HASH_LEN + sep + 1..].to_vec()))
}

fn pss_encode(message: &[u8], em_bits: usize, s_len: usize) -> Result<Vec<u8>, CryptopalError> {
    let m_hash = hash::hash(HashAlgorithm::Sha256, message);
    let em_len = em_bits.div_ceil(8);
    if em_len < s_len + HASH_LEN + 2 {
        return Err(CryptopalError::InvalidFormat {
            message: "modulus too small for PSS".to_owned(),
        });
    }
    let mut salt = vec![0u8; s_len];
    rand::fill(&mut salt);
    let mut m_prime = Vec::new();
    m_prime.extend_from_slice(&[0u8; 8]);
    m_prime.extend_from_slice(m_hash.as_bytes());
    m_prime.extend_from_slice(&salt);
    let h = hash::hash(HashAlgorithm::Sha256, &m_prime);

    let mut ps = vec![0u8; em_len - s_len - HASH_LEN - 2];
    ps.push(0x01);
    let mut db = ps;
    db.extend_from_slice(&salt);
    let db_mask = mgf1_sha256(h.as_bytes(), em_len - HASH_LEN - 1);
    let mut masked_db: Vec<u8> = db.iter().zip(db_mask.iter()).map(|(a, b)| a ^ b).collect();
    masked_db[0] &= 0xFF >> (8 * em_len - em_bits);
    let mut em = masked_db;
    em.extend_from_slice(h.as_bytes());
    em.push(0xbc);
    Ok(em)
}

fn pss_verify(message: &[u8], em: &[u8], em_bits: usize, s_len: usize) -> Result<(), CryptopalError> {
    let em_len = em.len();
    if em[em_len - 1] != 0xbc {
        return Err(CryptopalError::Signature {
            reason: "PSS trailer mismatch".to_owned(),
        });
    }
    let h = &em[em_len - HASH_LEN - 1..em_len - 1];
    let mut masked_db = em[..em_len - HASH_LEN - 1].to_vec();
    masked_db[0] &= 0xFF >> (8 * em_len - em_bits);
    let db_mask = mgf1_sha256(h, em_len - HASH_LEN - 1);
    let db: Vec<u8> = masked_db
        .iter()
        .zip(db_mask.iter())
        .map(|(a, b)| a ^ b)
        .collect();
    if db[..em_len - HASH_LEN - s_len - 2].iter().any(|&b| b != 0) || db[em_len - HASH_LEN - s_len - 2] != 0x01
    {
        return Err(CryptopalError::Signature {
            reason: "PSS padding invalid".to_owned(),
        });
    }
    let salt = &db[db.len() - s_len..];
    let m_hash = hash::hash(HashAlgorithm::Sha256, message);
    let mut m_prime = Vec::new();
    m_prime.extend_from_slice(&[0u8; 8]);
    m_prime.extend_from_slice(m_hash.as_bytes());
    m_prime.extend_from_slice(salt);
    let h_prime = hash::hash(HashAlgorithm::Sha256, &m_prime);
    if h != h_prime.as_bytes() {
        return Err(CryptopalError::Signature {
            reason: "PSS hash mismatch".to_owned(),
        });
    }
    Ok(())
}

fn mgf1_sha256(seed: &[u8], length: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(length);
    let mut counter = 0u32;
    while out.len() < length {
        let mut input = seed.to_vec();
        input.extend_from_slice(&counter.to_be_bytes());
        out.extend_from_slice(hash::hash(HashAlgorithm::Sha256, &input).as_bytes());
        counter += 1;
    }
    out.truncate(length);
    out
}

fn key_bytes(mod_bits: u64) -> usize {
    mod_bits.div_ceil(8) as usize
}

fn biguint_to_fixed(n: &BigUint, len: usize) -> Vec<u8> {
    let v = biguint_to_bytes(n);
    if v.len() < len {
        let mut padded = vec![0u8; len - v.len()];
        padded.extend(v);
        padded
    } else {
        v
    }
}
