//! Minimal DER ASN.1 helpers for PKCS#1/#8 keys and SPKI public keys.

use crate::asymmetric::{
    EcdhP256PublicKey, RsaPrivateKey, RsaPublicKey, X25519PrivateKey, X25519PublicKey,
};
use crate::error::CryptopalError;
use crate::sign::{Ed25519PrivateKey, Ed25519PublicKey};
use num_bigint::BigUint;

/// Parsed RSA private key material from DER (includes prime factors).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RsaPrivateKeyMaterial {
    pub key: RsaPrivateKey,
    pub p: BigUint,
    pub q: BigUint,
}

/// rsaEncryption OID (1.2.840.113549.1.1.1).
const RSA_ENCRYPTION_OID: &[u8] = &[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
];

/// ecPublicKey OID (1.2.840.10045.2.1).
const EC_PUBLIC_KEY_OID: &[u8] = &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];

/// secp256r1 / prime256v1 OID (1.2.840.10045.3.1.7).
const PRIME256V1_OID: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];

/// id-Ed25519 OID (1.3.101.112).
const ED25519_OID: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x70];

/// id-X25519 OID (1.3.101.110).
const X25519_OID: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x6e];

/// Parsed SPKI public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpkiPublicKey {
    Rsa(RsaPublicKey),
    Ed25519(Ed25519PublicKey),
    X25519(X25519PublicKey),
    EcP256(EcdhP256PublicKey),
}

/// Parsed PKCS#8 private key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pkcs8PrivateKey {
    Rsa(RsaPrivateKeyMaterial),
    Ed25519(Ed25519PrivateKey),
    X25519(X25519PrivateKey),
}

/// Encodes an RSA public key as PKCS#1 RSAPublicKey DER.
pub fn rsa_public_key_to_der(key: &RsaPublicKey) -> Result<Vec<u8>, CryptopalError> {
    let n = integer_to_der(&key.n);
    let e = integer_to_der(&key.e);
    Ok(sequence(&[n, e]))
}

/// Encodes an RSA private key as PKCS#1 RSAPrivateKey DER (two-prime form).
pub fn rsa_private_key_to_der(
    key: &RsaPrivateKey,
    p: &BigUint,
    q: &BigUint,
) -> Result<Vec<u8>, CryptopalError> {
    let version = vec![0x02, 0x01, 0x00];
    let n = integer_to_der(&key.n);
    let e = integer_to_der(&key.e);
    let d = integer_to_der(&key.d);
    let p_der = integer_to_der(p);
    let q_der = integer_to_der(q);
    let dp = integer_to_der(&(key.d.clone() % (p - 1u32)));
    let dq = integer_to_der(&(key.d.clone() % (q - 1u32)));
    let iq = integer_to_der(&crate::asymmetric::math::modinv(q, p)?);
    Ok(sequence(&[
        version, n, e, d, p_der, q_der, dp, dq, iq,
    ]))
}

/// Encodes an RSA private key as PKCS#8 PrivateKeyInfo DER.
pub fn rsa_private_key_to_pkcs8_der(
    key: &RsaPrivateKey,
    p: &BigUint,
    q: &BigUint,
) -> Result<Vec<u8>, CryptopalError> {
    let pkcs1 = rsa_private_key_to_der(key, p, q)?;
    let version = vec![0x02, 0x01, 0x00];
    let alg_id = rsa_algorithm_identifier();
    let private_key = octet_string(&pkcs1);
    Ok(sequence(&[version, alg_id, private_key]))
}

/// Parses PKCS#1 RSAPrivateKey DER.
pub fn rsa_private_key_from_der(der: &[u8]) -> Result<RsaPrivateKeyMaterial, CryptopalError> {
    let (_, content) = parse_sequence(der)?;
    if content.len() < 9 {
        return Err(CryptopalError::Asn1 {
            message: "RSAPrivateKey too short".to_owned(),
        });
    }
    let version = parse_integer(content[0])?;
    if version != BigUint::ZERO {
        return Err(CryptopalError::Asn1 {
            message: "unsupported RSAPrivateKey version".to_owned(),
        });
    }
    let n = parse_integer(content[1])?;
    let e = parse_integer(content[2])?;
    let d = parse_integer(content[3])?;
    let p = parse_integer(content[4])?;
    let q = parse_integer(content[5])?;
    Ok(RsaPrivateKeyMaterial {
        key: RsaPrivateKey { n, e, d },
        p,
        q,
    })
}

/// Parses PKCS#8 PrivateKeyInfo DER wrapping an RSA key.
pub fn rsa_private_key_from_pkcs8_der(der: &[u8]) -> Result<RsaPrivateKeyMaterial, CryptopalError> {
    match private_key_from_pkcs8_der(der)? {
        Pkcs8PrivateKey::Rsa(material) => Ok(material),
        _ => Err(CryptopalError::Asn1 {
            message: "PKCS#8 is not an RSA private key".to_owned(),
        }),
    }
}

/// Parses PKCS#1 RSAPublicKey DER.
pub fn rsa_public_key_from_der(der: &[u8]) -> Result<RsaPublicKey, CryptopalError> {
    let (_, content) = parse_sequence(der)?;
    if content.len() < 2 {
        return Err(CryptopalError::Asn1 {
            message: "RSAPublicKey too short".to_owned(),
        });
    }
    let n = parse_integer(content[0])?;
    let e = parse_integer(content[1])?;
    Ok(RsaPublicKey { n, e })
}

/// Encodes an RSA public key as SPKI (SubjectPublicKeyInfo) DER.
pub fn rsa_public_key_to_spki_der(key: &RsaPublicKey) -> Result<Vec<u8>, CryptopalError> {
    let pkcs1 = rsa_public_key_to_der(key)?;
    Ok(subject_public_key_info(rsa_algorithm_identifier(), pkcs1))
}

/// Parses an RSA public key from SPKI DER.
pub fn rsa_public_key_from_spki_der(der: &[u8]) -> Result<RsaPublicKey, CryptopalError> {
    match public_key_from_spki_der(der)? {
        SpkiPublicKey::Rsa(key) => Ok(key),
        _ => Err(CryptopalError::Asn1 {
            message: "SPKI is not an RSA public key".to_owned(),
        }),
    }
}

/// Encodes an Ed25519 public key as SPKI DER.
pub fn ed25519_public_key_to_spki_der(key: &Ed25519PublicKey) -> Vec<u8> {
    subject_public_key_info(ed25519_algorithm_identifier(), key.as_bytes().to_vec())
}

/// Parses an Ed25519 public key from SPKI DER.
pub fn ed25519_public_key_from_spki_der(der: &[u8]) -> Result<Ed25519PublicKey, CryptopalError> {
    match public_key_from_spki_der(der)? {
        SpkiPublicKey::Ed25519(key) => Ok(key),
        _ => Err(CryptopalError::Asn1 {
            message: "SPKI is not an Ed25519 public key".to_owned(),
        }),
    }
}

/// Encodes an X25519 public key as SPKI DER.
pub fn x25519_public_key_to_spki_der(key: &X25519PublicKey) -> Vec<u8> {
    subject_public_key_info(x25519_algorithm_identifier(), key.as_bytes().to_vec())
}

/// Parses an X25519 public key from SPKI DER.
pub fn x25519_public_key_from_spki_der(der: &[u8]) -> Result<X25519PublicKey, CryptopalError> {
    match public_key_from_spki_der(der)? {
        SpkiPublicKey::X25519(key) => Ok(key),
        _ => Err(CryptopalError::Asn1 {
            message: "SPKI is not an X25519 public key".to_owned(),
        }),
    }
}

/// Encodes an ECDH P-256 public key as SPKI DER.
pub fn ecdh_p256_public_key_to_spki_der(key: &EcdhP256PublicKey) -> Vec<u8> {
    subject_public_key_info(ec_p256_algorithm_identifier(), key.as_bytes().to_vec())
}

/// Parses an ECDH P-256 public key from SPKI DER.
pub fn ecdh_p256_public_key_from_spki_der(der: &[u8]) -> Result<EcdhP256PublicKey, CryptopalError> {
    match public_key_from_spki_der(der)? {
        SpkiPublicKey::EcP256(key) => Ok(key),
        _ => Err(CryptopalError::Asn1 {
            message: "SPKI is not a P-256 public key".to_owned(),
        }),
    }
}

/// Parses a public key from SPKI DER, dispatching on algorithm OID.
pub fn public_key_from_spki_der(der: &[u8]) -> Result<SpkiPublicKey, CryptopalError> {
    let (_, content) = parse_sequence(der)?;
    if content.len() < 2 {
        return Err(CryptopalError::Asn1 {
            message: "SubjectPublicKeyInfo too short".to_owned(),
        });
    }
    let oid = algorithm_identifier_oid(content[0])?;
    let key_bits = parse_bit_string(content[1])?;
    if oid == RSA_ENCRYPTION_OID {
        Ok(SpkiPublicKey::Rsa(rsa_public_key_from_der(key_bits)?))
    } else if oid == ED25519_OID {
        Ok(SpkiPublicKey::Ed25519(Ed25519PublicKey(parse_key32(key_bits)?)))
    } else if oid == X25519_OID {
        Ok(SpkiPublicKey::X25519(X25519PublicKey(parse_key32(key_bits)?)))
    } else if oid == EC_PUBLIC_KEY_OID {
        parse_ec_p256_algorithm_identifier(content[0])?;
        Ok(SpkiPublicKey::EcP256(EcdhP256PublicKey(key_bits.to_vec())))
    } else {
        Err(CryptopalError::Asn1 {
            message: "unsupported SPKI algorithm OID".to_owned(),
        })
    }
}

/// Encodes an Ed25519 private key seed as PKCS#8 PrivateKeyInfo DER.
pub fn ed25519_private_key_to_pkcs8_der(key: &Ed25519PrivateKey) -> Vec<u8> {
    private_key_info(ed25519_algorithm_identifier(), key.as_bytes())
}

/// Parses an Ed25519 private key from PKCS#8 DER.
pub fn ed25519_private_key_from_pkcs8_der(der: &[u8]) -> Result<Ed25519PrivateKey, CryptopalError> {
    match private_key_from_pkcs8_der(der)? {
        Pkcs8PrivateKey::Ed25519(key) => Ok(key),
        _ => Err(CryptopalError::Asn1 {
            message: "PKCS#8 is not an Ed25519 private key".to_owned(),
        }),
    }
}

/// Encodes an X25519 private key as PKCS#8 PrivateKeyInfo DER.
pub fn x25519_private_key_to_pkcs8_der(key: &X25519PrivateKey) -> Vec<u8> {
    private_key_info(x25519_algorithm_identifier(), key.as_bytes())
}

/// Parses an X25519 private key from PKCS#8 DER.
pub fn x25519_private_key_from_pkcs8_der(der: &[u8]) -> Result<X25519PrivateKey, CryptopalError> {
    match private_key_from_pkcs8_der(der)? {
        Pkcs8PrivateKey::X25519(key) => Ok(key),
        _ => Err(CryptopalError::Asn1 {
            message: "PKCS#8 is not an X25519 private key".to_owned(),
        }),
    }
}

/// Parses a private key from PKCS#8 DER, dispatching on algorithm OID.
pub fn private_key_from_pkcs8_der(der: &[u8]) -> Result<Pkcs8PrivateKey, CryptopalError> {
    let (_, content) = parse_sequence(der)?;
    if content.len() < 3 {
        return Err(CryptopalError::Asn1 {
            message: "PrivateKeyInfo too short".to_owned(),
        });
    }
    let version = parse_integer(content[0])?;
    if version != BigUint::ZERO {
        return Err(CryptopalError::Asn1 {
            message: "unsupported PrivateKeyInfo version".to_owned(),
        });
    }
    let oid = algorithm_identifier_oid(content[1])?;
    if oid == RSA_ENCRYPTION_OID {
        let pkcs1 = parse_octet_string(content[2])?;
        Ok(Pkcs8PrivateKey::Rsa(rsa_private_key_from_der(pkcs1)?))
    } else if oid == ED25519_OID {
        Ok(Pkcs8PrivateKey::Ed25519(Ed25519PrivateKey::from_bytes(parse_key32(
            parse_curve_private_key_octet(content[2])?,
        )?)))
    } else if oid == X25519_OID {
        Ok(Pkcs8PrivateKey::X25519(X25519PrivateKey::from_bytes(parse_key32(
            parse_curve_private_key_octet(content[2])?,
        )?)))
    } else {
        Err(CryptopalError::Asn1 {
            message: "unsupported PKCS#8 algorithm OID".to_owned(),
        })
    }
}

fn sequence(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for p in parts {
        body.extend_from_slice(p);
    }
    wrap_tag(0x30, &body)
}

fn octet_string(content: &[u8]) -> Vec<u8> {
    wrap_tag(0x04, content)
}

fn null_value() -> Vec<u8> {
    vec![0x05, 0x00]
}

fn rsa_algorithm_identifier() -> Vec<u8> {
    sequence(&[RSA_ENCRYPTION_OID.to_vec(), null_value()])
}

fn ed25519_algorithm_identifier() -> Vec<u8> {
    sequence(&[ED25519_OID.to_vec()])
}

fn x25519_algorithm_identifier() -> Vec<u8> {
    sequence(&[X25519_OID.to_vec()])
}

fn ec_p256_algorithm_identifier() -> Vec<u8> {
    sequence(&[EC_PUBLIC_KEY_OID.to_vec(), PRIME256V1_OID.to_vec()])
}

fn subject_public_key_info(algorithm: Vec<u8>, key_bytes: Vec<u8>) -> Vec<u8> {
    sequence(&[algorithm, bit_string(&key_bytes)])
}

fn private_key_info(algorithm: Vec<u8>, key_bytes: &[u8; 32]) -> Vec<u8> {
    let version = vec![0x02, 0x01, 0x00];
    let private_key = octet_string(key_bytes);
    sequence(&[version, algorithm, private_key])
}

fn bit_string(content: &[u8]) -> Vec<u8> {
    let mut body = vec![0u8];
    body.extend_from_slice(content);
    wrap_tag(0x03, &body)
}

fn algorithm_identifier_oid(data: &[u8]) -> Result<&[u8], CryptopalError> {
    if data.first() != Some(&0x30) {
        return Err(CryptopalError::Asn1 {
            message: "expected AlgorithmIdentifier SEQUENCE".to_owned(),
        });
    }
    let (_, content) = parse_sequence(data)?;
    if content.is_empty() {
        return Err(CryptopalError::Asn1 {
            message: "AlgorithmIdentifier too short".to_owned(),
        });
    }
    parse_oid(content[0])
}

fn parse_ec_p256_algorithm_identifier(data: &[u8]) -> Result<(), CryptopalError> {
    let (_, content) = parse_sequence(data)?;
    if content.len() < 2 {
        return Err(CryptopalError::Asn1 {
            message: "expected ecPublicKey parameters".to_owned(),
        });
    }
    let curve_oid = parse_oid(content[1])?;
    if curve_oid != PRIME256V1_OID {
        return Err(CryptopalError::Asn1 {
            message: "expected secp256r1 curve OID".to_owned(),
        });
    }
    Ok(())
}

fn parse_key32(bytes: &[u8]) -> Result<[u8; 32], CryptopalError> {
    if bytes.len() != 32 {
        return Err(CryptopalError::Asn1 {
            message: format!("expected 32-byte key, got {} bytes", bytes.len()),
        });
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(bytes);
    Ok(arr)
}

fn parse_curve_private_key_octet(data: &[u8]) -> Result<&[u8], CryptopalError> {
    let bytes = parse_octet_string(data)?;
    if bytes.len() == 32 {
        return Ok(bytes);
    }
    if bytes.first() == Some(&0x04) {
        let inner = parse_octet_string(bytes)?;
        if inner.len() == 32 {
            return Ok(inner);
        }
    }
    Err(CryptopalError::Asn1 {
        message: "expected 32-byte curve private key".to_owned(),
    })
}

fn parse_bit_string(data: &[u8]) -> Result<&[u8], CryptopalError> {
    if data.first() != Some(&0x03) {
        return Err(CryptopalError::Asn1 {
            message: "expected BIT STRING".to_owned(),
        });
    }
    let (len, len_bytes) = parse_length(&data[1..])?;
    let start = 1 + len_bytes;
    let end = start + len;
    if end > data.len() {
        return Err(CryptopalError::Asn1 {
            message: "truncated BIT STRING".to_owned(),
        });
    }
    let content = &data[start..end];
    if content.is_empty() {
        return Err(CryptopalError::Asn1 {
            message: "empty BIT STRING".to_owned(),
        });
    }
    if content[0] != 0 {
        return Err(CryptopalError::Asn1 {
            message: "unsupported BIT STRING unused-bits count".to_owned(),
        });
    }
    Ok(&content[1..])
}

fn integer_to_der(n: &BigUint) -> Vec<u8> {
    let mut bytes = n.to_bytes_be();
    if bytes.is_empty() {
        bytes.push(0);
    }
    if bytes[0] & 0x80 != 0 {
        bytes.insert(0, 0);
    }
    wrap_tag(0x02, &bytes)
}

fn wrap_tag(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend(length_encoding(content.len()));
    out.extend_from_slice(content);
    out
}

fn length_encoding(len: usize) -> Vec<u8> {
    if len < 128 {
        vec![len as u8]
    } else if len < 256 {
        vec![0x81, len as u8]
    } else {
        vec![0x82, (len >> 8) as u8, len as u8]
    }
}

fn parse_sequence(data: &[u8]) -> Result<(usize, Vec<&[u8]>), CryptopalError> {
    if data.first() != Some(&0x30) {
        return Err(CryptopalError::Asn1 {
            message: "expected SEQUENCE".to_owned(),
        });
    }
    let (len, len_bytes) = parse_length(&data[1..])?;
    let start = 1 + len_bytes;
    let end = start + len;
    if end > data.len() {
        return Err(CryptopalError::Asn1 {
            message: "truncated SEQUENCE".to_owned(),
        });
    }
    let mut items = Vec::new();
    let mut idx = start;
    while idx < end {
        let (item, consumed) = parse_any(&data[idx..])?;
        items.push(item);
        idx += consumed;
    }
    Ok((end, items))
}

fn parse_any(data: &[u8]) -> Result<(&[u8], usize), CryptopalError> {
    if data.is_empty() {
        return Err(CryptopalError::Asn1 {
            message: "unexpected end".to_owned(),
        });
    }
    let (len, len_bytes) = parse_length(&data[1..])?;
    let total = 1 + len_bytes + len;
    Ok((&data[..total], total))
}

fn parse_length(data: &[u8]) -> Result<(usize, usize), CryptopalError> {
    if data.is_empty() {
        return Err(CryptopalError::Asn1 {
            message: "missing length".to_owned(),
        });
    }
    if data[0] & 0x80 == 0 {
        return Ok((data[0] as usize, 1));
    }
    let count = (data[0] & 0x7f) as usize;
    if count == 0 || count + 1 > data.len() {
        return Err(CryptopalError::Asn1 {
            message: "invalid length".to_owned(),
        });
    }
    let mut len = 0usize;
    for b in &data[1..=count] {
        len = (len << 8) | *b as usize;
    }
    Ok((len, count + 1))
}

fn parse_integer(data: &[u8]) -> Result<BigUint, CryptopalError> {
    if data.first() != Some(&0x02) {
        return Err(CryptopalError::Asn1 {
            message: "expected INTEGER".to_owned(),
        });
    }
    let (len, len_bytes) = parse_length(&data[1..])?;
    let start = 1 + len_bytes;
    let end = start + len;
    let bytes = &data[start..end];
    Ok(BigUint::from_bytes_be(bytes))
}

fn parse_octet_string(data: &[u8]) -> Result<&[u8], CryptopalError> {
    if data.first() != Some(&0x04) {
        return Err(CryptopalError::Asn1 {
            message: "expected OCTET STRING".to_owned(),
        });
    }
    let (len, len_bytes) = parse_length(&data[1..])?;
    let start = 1 + len_bytes;
    let end = start + len;
    if end > data.len() {
        return Err(CryptopalError::Asn1 {
            message: "truncated OCTET STRING".to_owned(),
        });
    }
    Ok(&data[start..end])
}

fn parse_oid(data: &[u8]) -> Result<&[u8], CryptopalError> {
    if data.first() != Some(&0x06) {
        return Err(CryptopalError::Asn1 {
            message: "expected OBJECT IDENTIFIER".to_owned(),
        });
    }
    let (len, len_bytes) = parse_length(&data[1..])?;
    let start = 1 + len_bytes;
    let end = start + len;
    if end > data.len() {
        return Err(CryptopalError::Asn1 {
            message: "truncated OBJECT IDENTIFIER".to_owned(),
        });
    }
    Ok(&data[..end])
}
