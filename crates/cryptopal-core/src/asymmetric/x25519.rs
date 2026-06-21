use crate::encoding;
use crate::error::CryptopalError;
use x25519_dalek::{PublicKey, StaticSecret};

/// X25519 public key (32 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X25519PublicKey(pub [u8; 32]);

/// X25519 private key (32-byte clamped scalar).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X25519PrivateKey([u8; 32]);

/// X25519 key pair.
#[derive(Debug, Clone)]
pub struct X25519KeyPair {
    pub public: X25519PublicKey,
    pub private: X25519PrivateKey,
}

impl X25519PrivateKey {
    /// Parses a 32-byte private key from hex.
    pub fn from_hex(s: &str) -> Result<Self, CryptopalError> {
        let bytes = encoding::hex_decode(s.trim().trim_start_matches("0x").as_bytes())?;
        if bytes.len() != 32 {
            return Err(CryptopalError::InvalidFormat {
                message: "X25519 private key must be 32 bytes".to_owned(),
            });
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        Ok(Self(arr))
    }

    /// Wraps a 32-byte private key.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    fn static_secret(&self) -> StaticSecret {
        StaticSecret::from(self.0)
    }

    /// Returns the 32-byte private key material.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl X25519PublicKey {
    /// Parses a 32-byte public key from hex.
    pub fn from_hex(s: &str) -> Result<Self, CryptopalError> {
        let bytes = encoding::hex_decode(s.trim().trim_start_matches("0x").as_bytes())?;
        if bytes.len() != 32 {
            return Err(CryptopalError::InvalidFormat {
                message: "X25519 public key must be 32 bytes".to_owned(),
            });
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        Ok(Self(arr))
    }

    fn public_key(&self) -> PublicKey {
        PublicKey::from(self.0)
    }

    /// Returns the 32-byte public key.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Generates a random X25519 key pair.
pub fn x25519_generate() -> Result<X25519KeyPair, CryptopalError> {
    let mut bytes = [0u8; 32];
    rand::fill(&mut bytes);
    let secret = StaticSecret::from(bytes);
    let public = PublicKey::from(&secret);
    Ok(X25519KeyPair {
        public: X25519PublicKey(public.to_bytes()),
        private: X25519PrivateKey(secret.to_bytes()),
    })
}

/// Derives the public key from a private key.
pub fn x25519_public(private: &X25519PrivateKey) -> X25519PublicKey {
    let secret = private.static_secret();
    X25519PublicKey(PublicKey::from(&secret).to_bytes())
}

/// Computes the X25519 shared secret (32 bytes).
pub fn x25519_shared(
    private: &X25519PrivateKey,
    peer_public: &X25519PublicKey,
) -> Result<[u8; 32], CryptopalError> {
    let shared = private
        .static_secret()
        .diffie_hellman(&peer_public.public_key());
    Ok(*shared.as_bytes())
}

/// Computes the X25519 shared secret as hex.
pub fn x25519_shared_hex(
    private: &X25519PrivateKey,
    peer_public: &X25519PublicKey,
) -> Result<String, CryptopalError> {
    Ok(encoding::hex_encode(&x25519_shared(private, peer_public)?))
}
