use std::collections::HashMap;

/// Result of ECB mode detection by duplicate block analysis.
#[derive(Debug, Clone, PartialEq)]
pub struct EcbDetection {
    pub likely_ecb: bool,
    pub block_size: usize,
    pub total_blocks: usize,
    pub unique_blocks: usize,
    pub duplicate_blocks: usize,
    pub confidence: f64,
}

/// Detects likely AES-ECB (or fixed-block ECB) encryption via duplicate block counts.
///
/// Splits `data` into `block_size`-byte chunks (partial trailing blocks ignored).
/// `likely_ecb` is true when at least one block repeats — the Cryptopals Set 2 #6 heuristic.
pub fn detect_ecb(data: &[u8], block_size: usize) -> EcbDetection {
    if block_size == 0 {
        return EcbDetection {
            likely_ecb: false,
            block_size,
            total_blocks: 0,
            unique_blocks: 0,
            duplicate_blocks: 0,
            confidence: 0.0,
        };
    }

    let blocks: Vec<&[u8]> = data
        .chunks(block_size)
        .filter(|chunk| chunk.len() == block_size)
        .collect();

    let total_blocks = blocks.len();
    if total_blocks == 0 {
        return EcbDetection {
            likely_ecb: false,
            block_size,
            total_blocks: 0,
            unique_blocks: 0,
            duplicate_blocks: 0,
            confidence: 0.0,
        };
    }

    let mut counts: HashMap<&[u8], usize> = HashMap::new();
    for block in &blocks {
        *counts.entry(block).or_insert(0) += 1;
    }

    let unique_blocks = counts.len();
    let duplicate_blocks = total_blocks - unique_blocks;
    let confidence = duplicate_blocks as f64 / total_blocks as f64;

    EcbDetection {
        likely_ecb: duplicate_blocks > 0,
        block_size,
        total_blocks,
        unique_blocks,
        duplicate_blocks,
        confidence,
    }
}

/// Returns `(block_index, hex)` for each duplicate block occurrence after the first.
pub fn duplicate_block_offsets(data: &[u8], block_size: usize) -> Vec<(usize, String)> {
    if block_size == 0 {
        return Vec::new();
    }

    let mut seen: HashMap<Vec<u8>, usize> = HashMap::new();
    let mut duplicates = Vec::new();

    for (i, chunk) in data.chunks(block_size).enumerate() {
        if chunk.len() != block_size {
            continue;
        }
        let offset = i * block_size;
        if let Some(first_offset) = seen.get(chunk) {
            duplicates.push((
                offset,
                format!("dup of 0x{first_offset:08x}: {}", hex_block(chunk)),
            ));
        } else {
            seen.insert(chunk.to_vec(), offset);
        }
    }

    duplicates
}

fn hex_block(block: &[u8]) -> String {
    block.iter().map(|b| format!("{b:02x}")).collect()
}
