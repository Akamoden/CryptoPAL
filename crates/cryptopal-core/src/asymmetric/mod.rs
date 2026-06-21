//! Big-integer asymmetric cryptography (RSA, Diffie-Hellman).

pub mod dh;
pub mod ecdh_p256;
pub mod math;
pub mod primes;
pub mod rsa;
pub mod rsa_padding;
pub mod x25519;

pub use dh::{dh_public, dh_random_private, dh_shared, dh_shared_hex, DhParams};
pub use ecdh_p256::{
    ecdh_p256_generate, ecdh_p256_public, ecdh_p256_shared, ecdh_p256_shared_hex, EcdhP256KeyPair,
    EcdhP256PrivateKey, EcdhP256PublicKey,
};
pub use x25519::{
    x25519_generate, x25519_public, x25519_shared, x25519_shared_hex, X25519KeyPair, X25519PrivateKey,
    X25519PublicKey,
};
pub use math::{biguint_to_bytes, bytes_to_biguint, gcd, modexp, modinv, parse_hex, to_hex};
pub use primes::{generate_prime, is_probably_prime};
pub use rsa::{
    rsa_decrypt, rsa_encrypt, rsa_from_primes, rsa_generate, RsaGeneratedKey, RsaKeyPair,
    RsaPrivateKey, RsaPublicKey,
};
pub use rsa_padding::{rsa_oaep_decrypt, rsa_oaep_encrypt, rsa_pss_sign, rsa_pss_verify};
