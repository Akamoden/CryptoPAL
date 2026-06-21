use crate::encoding;
use crate::error::CryptopalError;
use p256::ecdh::diffie_hellman;
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::{PublicKey, SecretKey};

/// ECDH P-256 public key (SEC1 compressed or uncompressed bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EcdhP256PublicKey(pub Vec<u8>);

/// ECDH P-256 private key (32-byte scalar).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EcdhP256PrivateKey(pub [u8; 32]);

/// ECDH P-256 key pair.
#[derive(Debug, Clone)]
pub struct EcdhP256KeyPair {
    pub public: EcdhP256PublicKey,
    pub private: EcdhP256PrivateKey,
}

impl EcdhP256PrivateKey {
    /// Parses a 32-byte private key from hex.
    pub fn from_hex(s: &str) -> Result<Self, CryptopalError> {
        let bytes = encoding::hex_decode(s.trim().trim_start_matches("0x").as_bytes())?;
        if bytes.len() != 32 {
            return Err(CryptopalError::InvalidFormat {
                message: "P-256 private key must be 32 bytes".to_owned(),
            });
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        Ok(Self(arr))
    }

    fn secret_key(&self) -> Result<SecretKey, CryptopalError> {
        SecretKey::from_bytes((&self.0).into()).map_err(|e| CryptopalError::InvalidFormat {
            message: format!("invalid P-256 private key: {e}"),
        })
    }

    /// Returns the 32-byte private key scalar.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl EcdhP256PublicKey {
    /// Parses a SEC1-encoded public key from hex.
    pub fn from_hex(s: &str) -> Result<Self, CryptopalError> {
        let bytes = encoding::hex_decode(s.trim().trim_start_matches("0x").as_bytes())?;
        Ok(Self(bytes))
    }

    fn public_key(&self) -> Result<PublicKey, CryptopalError> {
        PublicKey::from_sec1_bytes(&self.0).map_err(|e| CryptopalError::InvalidFormat {
            message: format!("invalid P-256 public key: {e}"),
        })
    }

    /// Returns the SEC1-encoded public key bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Generates a random ECDH P-256 key pair.
pub fn ecdh_p256_generate() -> Result<EcdhP256KeyPair, CryptopalError> {
    let mut sk_bytes = [0u8; 32];
    rand::fill(&mut sk_bytes);
    let secret = SecretKey::from_bytes((&sk_bytes).into()).map_err(|e| CryptopalError::InvalidFormat {
        message: format!("failed to generate P-256 key: {e}"),
    })?;
    let public = secret.public_key();
    Ok(EcdhP256KeyPair {
        public: EcdhP256PublicKey(public.to_encoded_point(true).as_bytes().to_vec()),
        private: EcdhP256PrivateKey(secret.to_bytes().into()),
    })
}

/// Derives the compressed SEC1 public key from a private key.
pub fn ecdh_p256_public(private: &EcdhP256PrivateKey) -> Result<EcdhP256PublicKey, CryptopalError> {
    let secret = private.secret_key()?;
    Ok(EcdhP256PublicKey(
        secret
            .public_key()
            .to_encoded_point(true)
            .as_bytes()
            .to_vec(),
    ))
}

/// Computes the ECDH P-256 shared secret (32 bytes, x-coordinate).
pub fn ecdh_p256_shared(
    private: &EcdhP256PrivateKey,
    peer_public: &EcdhP256PublicKey,
) -> Result<[u8; 32], CryptopalError> {
    let secret = private.secret_key()?;
    let peer = peer_public.public_key()?;
    let shared = diffie_hellman(secret.to_nonzero_scalar(), peer.as_affine());
    Ok((*shared.raw_secret_bytes()).into())
}

/// Computes the ECDH P-256 shared secret as hex.
pub fn ecdh_p256_shared_hex(
    private: &EcdhP256PrivateKey,
    peer_public: &EcdhP256PublicKey,
) -> Result<String, CryptopalError> {
    Ok(encoding::hex_encode(&ecdh_p256_shared(private, peer_public)?))
}
