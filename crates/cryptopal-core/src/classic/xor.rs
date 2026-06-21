use crate::types::{ByteBuf, Score};

/// Repeating-key XOR: `key` cycles across `data`.
pub fn xor_apply(data: &[u8], key: &[u8]) -> ByteBuf {
    ByteBuf(
        data.iter()
            .enumerate()
            .map(|(i, &b)| b ^ key[i % key.len()])
            .collect(),
    )
}

/// Scores a byte slice on English letter frequency (Cryptopals-style heuristic).
pub fn english_score(data: &[u8]) -> Score {
    const WEIGHTS: [(u8, f64); 13] = [
        (b' ', 13.0),
        (b'e', 12.7),
        (b't', 9.1),
        (b'a', 8.2),
        (b'o', 7.5),
        (b'i', 7.0),
        (b'n', 6.7),
        (b's', 6.3),
        (b'h', 6.1),
        (b'r', 6.0),
        (b'd', 4.3),
        (b'l', 4.0),
        (b'u', 2.8),
    ];
    if data.is_empty() {
        return Score::new(0.0);
    }
    let printable: f64 = data
        .iter()
        .filter(|&&b| b.is_ascii_graphic() || b == b' ')
        .count() as f64;
    if printable / (data.len() as f64) < 0.8 {
        return Score::new(0.0);
    }
    let raw = data
        .iter()
        .map(|&b| {
            let lower = b.to_ascii_lowercase();
            WEIGHTS
                .iter()
                .find(|&&(c, _)| c == lower)
                .map(|&(_, w)| w)
                .unwrap_or(0.0)
        })
        .sum::<f64>()
        / data.len() as f64;
    Score::new(raw)
}

/// Single-byte XOR key candidate from printable-ratio search.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct XorKeyCandidate {
    pub key: u8,
    pub printable_ratio: f64,
}

/// Result of brute-forcing a single-byte XOR key.
#[derive(Debug, Clone, PartialEq)]
pub struct XorBruteHit {
    pub key: u8,
    pub score: Score,
    pub plaintext: ByteBuf,
}

/// Single-byte XOR key search by printable ratio (sample should be small, e.g. first 4KB).
pub fn xor_search(data: &[u8]) -> Vec<XorKeyCandidate> {
    if data.is_empty() {
        return Vec::new();
    }
    let len = data.len() as f64;
    let mut hits: Vec<XorKeyCandidate> = (1u8..=255)
        .filter_map(|key| {
            let printable = data
                .iter()
                .filter(|&&b| (b ^ key).is_ascii_graphic() || (b ^ key) == b' ')
                .count();
            let score = printable as f64 / len;
            (score > 0.5).then_some(XorKeyCandidate {
                key,
                printable_ratio: score,
            })
        })
        .collect();
    hits.sort_unstable_by(|a, b| b.printable_ratio.total_cmp(&a.printable_ratio));
    hits
}

/// Brute-forces all 256 single-byte XOR keys; returns top `limit` by English score.
pub fn xor_brute(data: &[u8], limit: usize) -> Vec<XorBruteHit> {
    let mut results: Vec<XorBruteHit> = (0u8..=255)
        .map(|key| {
            let decoded = xor_apply(data, &[key]);
            let score = english_score(decoded.as_bytes());
            XorBruteHit {
                key,
                score,
                plaintext: decoded,
            }
        })
        .collect();
    results.sort_unstable_by(|a, b| b.score.value().total_cmp(&a.score.value()));
    results.truncate(limit);
    results
}
