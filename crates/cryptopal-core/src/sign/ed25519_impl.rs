use crate::encoding;
use crate::error::CryptopalError;
use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
use rand::Rng;

/// Ed25519 public key (32 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ed25519PublicKey(pub [u8; 32]);

/// Ed25519 private key seed (32 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ed25519PrivateKey([u8; 32]);

/// Ed25519 key pair.
#[derive(Debug, Clone)]
pub struct Ed25519KeyPair {
    pub public: Ed25519PublicKey,
    pub private: Ed25519PrivateKey,
}

/// Ed25519 signature (64 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ed25519Signature(pub [u8; 64]);

impl Ed25519PrivateKey {
    /// Parses a 32-byte seed from hex.
    pub fn from_hex(s: &str) -> Result<Self, CryptopalError> {
        let bytes = encoding::hex_decode(s.trim().trim_start_matches("0x").as_bytes())?;
        if bytes.len() != 32 {
            return Err(CryptopalError::InvalidFormat {
                message: "Ed25519 seed must be 32 bytes".to_owned(),
            });
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        Ok(Self(arr))
    }

    /// Wraps a 32-byte seed.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    fn signing_key(&self) -> SigningKey {
        SigningKey::from_bytes(&self.0)
    }

    /// Returns the 32-byte seed.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Ed25519PublicKey {
    /// Parses a 32-byte public key from hex.
    pub fn from_hex(s: &str) -> Result<Self, CryptopalError> {
        let bytes = encoding::hex_decode(s.trim().trim_start_matches("0x").as_bytes())?;
        if bytes.len() != 32 {
            return Err(CryptopalError::InvalidFormat {
                message: "Ed25519 public key must be 32 bytes".to_owned(),
            });
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        Ok(Self(arr))
    }

    fn verifying_key(&self) -> Result<VerifyingKey, CryptopalError> {
        VerifyingKey::from_bytes(&self.0).map_err(|e| CryptopalError::Signature {
            reason: e.to_string(),
        })
    }

    /// Returns the 32-byte public key.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Ed25519Signature {
    /// Parses a 64-byte signature from hex.
    pub fn from_hex(s: &str) -> Result<Self, CryptopalError> {
        let bytes = encoding::hex_decode(s.trim().trim_start_matches("0x").as_bytes())?;
        if bytes.len() != 64 {
            return Err(CryptopalError::InvalidFormat {
                message: "Ed25519 signature must be 64 bytes".to_owned(),
            });
        }
        let mut arr = [0u8; 64];
        arr.copy_from_slice(&bytes);
        Ok(Self(arr))
    }

    /// Returns the 64-byte signature.
    pub fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }
}

/// Generates a random Ed25519 key pair.
pub fn ed25519_generate() -> Result<Ed25519KeyPair, CryptopalError> {
    let mut seed = [0u8; 32];
    rand::rng().fill_bytes(&mut seed);
    let signing = SigningKey::from_bytes(&seed);
    let verifying = signing.verifying_key();
    Ok(Ed25519KeyPair {
        public: Ed25519PublicKey(verifying.to_bytes()),
        private: Ed25519PrivateKey(seed),
    })
}

/// Signs a message with Ed25519.
pub fn ed25519_sign(private: &Ed25519PrivateKey, message: &[u8]) -> Ed25519Signature {
    let sig = private.signing_key().sign(message);
    Ed25519Signature(sig.to_bytes())
}

/// Verifies an Ed25519 signature.
pub fn ed25519_verify(
    public: &Ed25519PublicKey,
    message: &[u8],
    signature: &Ed25519Signature,
) -> Result<(), CryptopalError> {
    let vk = public.verifying_key()?;
    let sig = ed25519_dalek::Signature::from_bytes(&signature.0);
    vk.verify(message, &sig)
        .map_err(|e| CryptopalError::Signature {
            reason: e.to_string(),
        })
}
