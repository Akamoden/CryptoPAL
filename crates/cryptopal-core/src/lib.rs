//! CryptoPAL — cryptanalysis engine for learning and forensics.

pub mod analyze;
pub mod asymmetric;
pub mod classic;
pub mod detect;
pub mod encoding;
pub mod error;
pub mod grep;
pub mod hash;
pub mod kdf;
pub mod mac;
pub mod oracle;
pub mod padding;
pub mod pipeline;
pub mod sign;
pub mod symmetric;
pub mod types;

/// Stable entry points most callers need.
pub mod prelude {
    pub use crate::analyze::{analyze, AnalysisReport};
    pub use crate::classic::{
        crack_repeating_key_xor, detect_ecb, english_score, hamming_distance, xor_apply,
        xor_brute, EcbDetection, KeySizeScore, RepeatingKeyResult, XorBruteHit, XorKeyCandidate,
    };
    pub use crate::encoding::{decode, encode, WireFormat};
    pub use crate::error::CryptopalError;
    pub use crate::oracle::{
        cbc_padding_oracle_decrypt, ecb_byte_at_a_time_decrypt, CbcPaddingLabOracle, EcbLabOracle,
    };
    pub use crate::symmetric::{
        aes_block, aes_gcm_decrypt, aes_gcm_decrypt_tracked, aes_gcm_encrypt,
        aes_gcm_encrypt_tracked, aes128_ecb_decrypt, chacha20_poly1305_decrypt,
        chacha20_poly1305_encrypt, AeadAlgorithm, AesBlockParams, AesGcmParams,
        ChaCha20Poly1305Params, GcmNonceTracker, BlockMode, CipherDirection, PaddingMode,
    };
    pub use crate::asymmetric::{
        dh_public, dh_shared, dh_shared_hex, ecdh_p256_generate, ecdh_p256_shared_hex,
        parse_hex, rsa_decrypt, rsa_encrypt, rsa_from_primes, rsa_generate, rsa_oaep_decrypt,
        rsa_oaep_encrypt, rsa_pss_sign, rsa_pss_verify, to_hex, x25519_generate, x25519_shared_hex,
        DhParams, EcdhP256KeyPair, RsaGeneratedKey, RsaKeyPair, X25519KeyPair,
    };
    pub use crate::encoding::der::{
        ecdh_p256_public_key_from_spki_der, ecdh_p256_public_key_to_spki_der,
        ed25519_private_key_from_pkcs8_der, ed25519_private_key_to_pkcs8_der,
        ed25519_public_key_from_spki_der, ed25519_public_key_to_spki_der,
        private_key_from_pkcs8_der, public_key_from_spki_der, rsa_private_key_from_pkcs8_der,
        rsa_private_key_to_pkcs8_der, rsa_public_key_from_der, rsa_public_key_from_spki_der,
        rsa_public_key_to_der, rsa_public_key_to_spki_der, x25519_private_key_from_pkcs8_der,
        x25519_private_key_to_pkcs8_der, x25519_public_key_from_spki_der,
        x25519_public_key_to_spki_der, Pkcs8PrivateKey, RsaPrivateKeyMaterial, SpkiPublicKey,
    };
    pub use crate::encoding::pem::{pem_decode, pem_encode};
    pub use crate::hash::{hash, hash_hex, HashAlgorithm};
    pub use crate::kdf::{
        argon2id_derive, hkdf_expand, hkdf_extract, hkdf_sha256, pbkdf2_hmac_sha1,
        pbkdf2_hmac_sha256, scrypt_derive, Argon2Params, ScryptCost,
    };
    pub use crate::mac::{constant_time_eq, hmac, hmac_verify, MacAlgorithm};
    pub use crate::mac::poly1305::poly1305_mac;
    pub use crate::sign::{
        ecdsa_p256_generate, ecdsa_p256_sign, ecdsa_p256_verify, ed25519_generate, ed25519_sign,
        ed25519_verify, EcdsaP256KeyPair, Ed25519KeyPair,
    };
    pub use crate::padding::{pkcs7_pad, pkcs7_unpad, pkcs7_valid};
    pub use crate::types::{ByteBuf, Iv, Key, KeyAlgorithm, Score};
}
