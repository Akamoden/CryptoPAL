use std::fmt::Write;

use crate::detect::{self, FileType};

/// Summary report from a one-pass analysis of raw bytes.
#[derive(Debug, Clone, PartialEq)]
pub struct AnalysisReport {
    pub file_type: FileType,
    pub size: usize,
    pub entropy: f64,
    pub entropy_label: &'static str,
}

/// Runs file-type detection and entropy analysis in one call.
pub fn analyze(data: &[u8]) -> AnalysisReport {
    let ent = entropy(data);
    AnalysisReport {
        file_type: detect::detect(data),
        size: data.len(),
        entropy: ent,
        entropy_label: entropy_label(ent),
    }
}

/// Shannon entropy of `data` in bits per byte (0.0–8.0).
pub fn entropy(data: &[u8]) -> f64 {
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    if data.is_empty() {
        return 0.0;
    }
    let len = data.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

/// Extracts contiguous ASCII printable runs of at least `min_len` bytes.
pub fn extract_strings(data: &[u8], min_len: usize) -> Vec<String> {
    let mut results = Vec::new();
    let mut run: Vec<u8> = Vec::new();
    for &b in data {
        if b.is_ascii_graphic() || b == b' ' {
            run.push(b);
        } else if run.len() >= min_len {
            results.push(String::from_utf8_lossy(&run).into_owned());
            run.clear();
        } else {
            run.clear();
        }
    }
    if run.len() >= min_len {
        results.push(String::from_utf8_lossy(&run).into_owned());
    }
    results
}

/// Classic hex dump preview: `rows` lines of 16 bytes each.
pub fn hex_preview(data: &[u8], rows: usize) -> String {
    let mut out = String::new();
    for (i, chunk) in data.chunks(16).take(rows).enumerate() {
        let _ = write!(out, "{:08x}  ", i * 16);
        for b in chunk {
            let _ = write!(out, "{:02x} ", b);
        }
        for _ in chunk.len()..16 {
            out.push_str("   ");
        }
        out.push(' ');
        for &b in chunk {
            out.push(if b.is_ascii_graphic() || b == b' ' {
                b as char
            } else {
                '.'
            });
        }
        out.push('\n');
    }
    out
}

/// Byte frequency table sorted descending by count.
pub fn byte_frequency(data: &[u8]) -> Vec<(u8, usize)> {
    let mut counts = [0usize; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let mut freq: Vec<(u8, usize)> = counts
        .iter()
        .enumerate()
        .filter(|&(_, &c)| c > 0)
        .map(|(i, &c)| (i as u8, c))
        .collect();
    freq.sort_unstable_by_key(|b| std::cmp::Reverse(b.1));
    freq
}

/// Returns `(offset, entropy)` for fixed-size blocks at or above `threshold`.
pub fn high_entropy_blocks(data: &[u8], block_size: usize, threshold: f64) -> Vec<(usize, f64)> {
    if block_size == 0 {
        return Vec::new();
    }
    data.chunks(block_size)
        .enumerate()
        .filter_map(|(i, chunk)| {
            let e = entropy(chunk);
            (e >= threshold).then_some((i * block_size, e))
        })
        .collect()
}

/// Maps entropy to a human-readable classification label.
pub fn entropy_label(ent: f64) -> &'static str {
    if ent < 3.5 {
        "low — likely plaintext"
    } else if ent < 6.0 {
        "moderate"
    } else if ent < 7.5 {
        "high — possible encryption or compression"
    } else {
        "very high — likely encrypted or packed"
    }
}
