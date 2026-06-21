use crate::error::CryptopalError;
use crate::types::ByteBuf;

/// Recovers hidden suffix bytes from an ECB encryption oracle (Cryptopals Set 2 #14).
///
/// `max_bytes` limits how many secret bytes to recover (use the hidden suffix length when known).
/// The oracle encrypts `input || hidden_suffix` under AES-ECB with PKCS#7 padding.
pub fn ecb_byte_at_a_time_decrypt(
    block_size: usize,
    max_bytes: usize,
    oracle: impl Fn(&[u8]) -> Vec<u8>,
) -> Result<ByteBuf, CryptopalError> {
    if block_size == 0 {
        return Err(CryptopalError::InvalidFormat {
            message: "block size must be greater than zero".to_owned(),
        });
    }
    if max_bytes == 0 {
        return Ok(ByteBuf(Vec::new()));
    }

    let block_size = detect_block_size(&oracle, block_size)?;
    let mut recovered = Vec::with_capacity(max_bytes);

    while recovered.len() < max_bytes {
        let pad_short = block_size - (recovered.len() + 1) % block_size;
        let pad_short = if pad_short == block_size { 0 } else { pad_short };
        let pad_len = pad_short + block_size * (recovered.len() / block_size);
        let padding = vec![b'A'; pad_len];

        let block_index = (pad_len + recovered.len()) / block_size;
        let block_start = block_index * block_size;
        let block_end = block_start + block_size;

        let reference = oracle(&padding);
        if reference.len() < block_end {
            return Err(CryptopalError::OracleFailed {
                reason: format!("ciphertext too short for block {block_index}"),
            });
        }
        let target = &reference[block_start..block_end];

        let mut found = false;
        for guess in 0u8..=255 {
            let mut attempt_input = padding.clone();
            attempt_input.extend(&recovered);
            attempt_input.push(guess);

            let attempt = oracle(&attempt_input);
            if attempt.len() >= block_end && &attempt[block_start..block_end] == target {
                recovered.push(guess);
                found = true;
                break;
            }
        }

        if !found {
            return Err(CryptopalError::OracleFailed {
                reason: format!("could not recover byte at offset {}", recovered.len()),
            });
        }
    }

    Ok(ByteBuf(recovered))
}

fn detect_block_size(oracle: &impl Fn(&[u8]) -> Vec<u8>, hint: usize) -> Result<usize, CryptopalError> {
    let base = oracle(&[]).len();
    for i in 1..=64 {
        let len = oracle(&vec![b'A'; i]).len();
        if len > base {
            let size = len - base;
            if hint == 0 || size == hint {
                return Ok(size);
            }
        }
    }
    if hint > 0 {
        Ok(hint)
    } else {
        Err(CryptopalError::OracleFailed {
            reason: "could not detect ECB block size".to_owned(),
        })
    }
}
