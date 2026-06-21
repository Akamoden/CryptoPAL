use poly1305::universal_hash::{KeyInit, UniversalHash};
use poly1305::{Key, Poly1305};

/// Poly1305 one-time authenticator (RFC 8439).
///
/// Uses the `poly1305` crate for the limb arithmetic; ChaCha20-Poly1305 AEAD
/// composes this with explicit RFC 8439 layout logic in `symmetric::aead`.
pub fn poly1305_mac(message: &[u8], key: &[u8; 32]) -> [u8; 16] {
    let mut mac = Poly1305::new(Key::from_slice(key));
    mac.update_padded(message);
    let tag = mac.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(tag.as_slice());
    out
}
