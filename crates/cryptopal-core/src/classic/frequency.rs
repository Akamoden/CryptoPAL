use crate::error::CryptopalError;
use crate::types::ByteBuf;

use super::xor::{english_score, xor_apply, xor_brute};

/// Hamming distance between two equal-length byte slices (bit differences).
///
/// Returns [`CryptopalError::LengthMismatch`] when lengths differ.
pub fn hamming_distance(a: &[u8], b: &[u8]) -> Result<u32, CryptopalError> {
    if a.len() != b.len() {
        return Err(CryptopalError::LengthMismatch {
            a_len: a.len(),
            b_len: b.len(),
        });
    }
    Ok(a.iter()
        .zip(b)
        .map(|(&x, &y)| (x ^ y).count_ones())
        .sum())
}

/// Normalized edit distance for a candidate repeating-XOR key size (Cryptopals Set 1 #6).
///
/// Averages Hamming distance across up to four consecutive block pairs, divided by key size.
pub fn normalized_edit_distance(data: &[u8], key_size: usize) -> Result<f64, CryptopalError> {
    if key_size == 0 {
        return Err(CryptopalError::InvalidFormat {
            message: "key size must be greater than zero".to_owned(),
        });
    }
    if data.len() < key_size * 2 {
        return Err(CryptopalError::InsufficientData {
            needed: key_size * 2,
            actual: data.len(),
        });
    }

    let max_pairs = 4;
    let available_pairs = (data.len() / key_size).saturating_sub(1);
    let pairs = max_pairs.min(available_pairs);
    if pairs == 0 {
        return Err(CryptopalError::InsufficientData {
            needed: key_size * 2,
            actual: data.len(),
        });
    }

    let mut total = 0u32;
    for i in 0..pairs {
        let start_a = i * key_size;
        let start_b = (i + 1) * key_size;
        total += hamming_distance(&data[start_a..start_a + key_size], &data[start_b..start_b + key_size])?;
    }

    Ok(total as f64 / (pairs as f64 * key_size as f64))
}

/// Ranked key-size candidate from edit-distance analysis.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct KeySizeScore {
    pub key_size: usize,
    pub normalized_distance: f64,
}

/// Scores each key size in `key_sizes` by normalized edit distance (lower is better).
pub fn score_key_sizes(
    data: &[u8],
    key_sizes: &std::ops::RangeInclusive<usize>,
) -> Vec<KeySizeScore> {
    let mut scores: Vec<KeySizeScore> = key_sizes
        .clone()
        .filter_map(|key_size| {
            normalized_edit_distance(data, key_size).ok().map(|normalized_distance| KeySizeScore {
                key_size,
                normalized_distance,
            })
        })
        .collect();
    scores.sort_unstable_by(|a, b| a.normalized_distance.total_cmp(&b.normalized_distance));
    scores
}

/// Result of cracking a repeating-key XOR ciphertext.
#[derive(Debug, Clone, PartialEq)]
pub struct RepeatingKeyResult {
    pub key_size: usize,
    pub key: ByteBuf,
    pub plaintext: ByteBuf,
    pub score: f64,
}

/// Cracks repeating-key XOR by key-size analysis and per-column single-byte XOR brute force.
///
/// Picks the key size with the lowest normalized edit distance in `key_sizes`, then
/// transposes blocks and brute-forces each key byte independently.
pub fn crack_repeating_key_xor(
    ciphertext: &[u8],
    key_sizes: &std::ops::RangeInclusive<usize>,
) -> Result<RepeatingKeyResult, CryptopalError> {
    let ranked = score_key_sizes(ciphertext, key_sizes);
    let best = ranked.first().ok_or(CryptopalError::InsufficientData {
        needed: key_sizes.start() * 2,
        actual: ciphertext.len(),
    })?;

    crack_with_key_size(ciphertext, best.key_size)
}

/// Cracks repeating-key XOR when the key length is already known.
pub fn crack_with_key_size(ciphertext: &[u8], key_size: usize) -> Result<RepeatingKeyResult, CryptopalError> {
    if key_size == 0 {
        return Err(CryptopalError::InvalidFormat {
            message: "key size must be greater than zero".to_owned(),
        });
    }
    if ciphertext.len() < key_size {
        return Err(CryptopalError::InsufficientData {
            needed: key_size,
            actual: ciphertext.len(),
        });
    }

    let mut key_bytes = Vec::with_capacity(key_size);
    for col in 0..key_size {
        let column: Vec<u8> = ciphertext.iter().skip(col).step_by(key_size).copied().collect();
        let hits = xor_brute(&column, 1);
        let hit = hits.into_iter().next().ok_or(CryptopalError::InsufficientData {
            needed: 1,
            actual: 0,
        })?;
        key_bytes.push(hit.key);
    }

    let key = ByteBuf::from(key_bytes.clone());
    let plaintext = xor_apply(ciphertext, &key_bytes);
    let score = english_score(plaintext.as_bytes()).value();

    Ok(RepeatingKeyResult {
        key_size,
        key,
        plaintext,
        score,
    })
}
