use crate::encoding;
use crate::error::CryptopalError;
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};

/// ECDSA P-256 public key (SEC1 compressed or uncompressed bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EcdsaP256PublicKey(pub Vec<u8>);

/// ECDSA P-256 private key (32-byte scalar).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EcdsaP256PrivateKey(pub [u8; 32]);

/// ECDSA P-256 key pair.
#[derive(Debug, Clone)]
pub struct EcdsaP256KeyPair {
    pub public: EcdsaP256PublicKey,
    pub private: EcdsaP256PrivateKey,
}

/// ECDSA P-256 signature (DER-encoded).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EcdsaP256Signature(pub Vec<u8>);

impl EcdsaP256PrivateKey {
    /// Parses a 32-byte scalar from hex.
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

    fn signing_key(&self) -> Result<SigningKey, CryptopalError> {
        SigningKey::from_bytes((&self.0).into()).map_err(|e| CryptopalError::Signature {
            reason: e.to_string(),
        })
    }
}

impl EcdsaP256PublicKey {
    /// Parses a SEC1-encoded public key from hex.
    pub fn from_hex(s: &str) -> Result<Self, CryptopalError> {
        let bytes = encoding::hex_decode(s.trim().trim_start_matches("0x").as_bytes())?;
        Ok(Self(bytes))
    }

    fn verifying_key(&self) -> Result<VerifyingKey, CryptopalError> {
        VerifyingKey::from_sec1_bytes(&self.0).map_err(|e| CryptopalError::Signature {
            reason: e.to_string(),
        })
    }
}

impl EcdsaP256Signature {
    /// Parses a DER-encoded signature from hex.
    pub fn from_hex(s: &str) -> Result<Self, CryptopalError> {
        let bytes = encoding::hex_decode(s.trim().trim_start_matches("0x").as_bytes())?;
        Ok(Self(bytes))
    }
}

/// Generates a random ECDSA P-256 key pair.
pub fn ecdsa_p256_generate() -> Result<EcdsaP256KeyPair, CryptopalError> {
    let mut sk_bytes = [0u8; 32];
    rand::fill(&mut sk_bytes);
    let signing = SigningKey::from_bytes((&sk_bytes).into()).map_err(|e| CryptopalError::Signature {
        reason: e.to_string(),
    })?;
    let verifying = signing.verifying_key();
    Ok(EcdsaP256KeyPair {
        public: EcdsaP256PublicKey(verifying.to_encoded_point(true).as_bytes().to_vec()),
        private: EcdsaP256PrivateKey(signing.to_bytes().into()),
    })
}

/// Signs a message with ECDSA P-256 (hashed internally by the crate).
pub fn ecdsa_p256_sign(
    private: &EcdsaP256PrivateKey,
    message: &[u8],
) -> Result<EcdsaP256Signature, CryptopalError> {
    let sig: Signature = private.signing_key()?.sign(message);
    Ok(EcdsaP256Signature(sig.to_der().as_bytes().to_vec()))
}

/// Verifies an ECDSA P-256 signature over a message.
pub fn ecdsa_p256_verify(
    public: &EcdsaP256PublicKey,
    message: &[u8],
    signature: &EcdsaP256Signature,
) -> Result<(), CryptopalError> {
    ecdsa_p256_verify_message(public, message, signature)
}

/// Verifies an ECDSA P-256 signature over a message.
pub fn ecdsa_p256_verify_message(
    public: &EcdsaP256PublicKey,
    message: &[u8],
    signature: &EcdsaP256Signature,
) -> Result<(), CryptopalError> {
    let vk = public.verifying_key()?;
    let sig = Signature::from_der(&signature.0).map_err(|e| CryptopalError::Signature {
        reason: e.to_string(),
    })?;
    vk.verify(message, &sig)
        .map_err(|e| CryptopalError::Signature {
            reason: e.to_string(),
        })
}
