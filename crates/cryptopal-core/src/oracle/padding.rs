use crate::error::CryptopalError;
use crate::types::ByteBuf;

/// Decrypts AES-CBC ciphertext with a padding oracle (Cryptopals Set 2 #16 / Set 3 #17).
///
/// `iv_and_ciphertext` is `IV || C1 || C2 || ... || Cn`. The oracle receives a full
/// message of the same length suffix and returns `true` when PKCS#7 padding is valid
/// after CBC decryption under the hidden key.
pub fn cbc_padding_oracle_decrypt(
    iv_and_ciphertext: &[u8],
    block_size: usize,
    oracle: impl Fn(&[u8]) -> bool,
) -> Result<ByteBuf, CryptopalError> {
    if block_size == 0 {
        return Err(CryptopalError::InvalidFormat {
            message: "block size must be greater than zero".to_owned(),
        });
    }
    if !iv_and_ciphertext.len().is_multiple_of(block_size) {
        return Err(CryptopalError::InvalidBlockSize {
            expected: block_size,
            actual: iv_and_ciphertext.len(),
        });
    }
    if iv_and_ciphertext.len() < block_size * 2 {
        return Err(CryptopalError::InsufficientData {
            needed: block_size * 2,
            actual: iv_and_ciphertext.len(),
        });
    }

    let blocks: Vec<&[u8]> = iv_and_ciphertext.chunks(block_size).collect();
    let num_cipher_blocks = blocks.len() - 1;

    let mut plaintext_blocks: Vec<Vec<u8>> = Vec::with_capacity(num_cipher_blocks);

    for idx in (1..=num_cipher_blocks).rev() {
        let prev = blocks[idx - 1];
        let curr = blocks[idx];
        let tail = iv_and_ciphertext[idx * block_size..].to_vec();
        let block_plain = decrypt_block_with_oracle(prev, curr, &tail, block_size, &oracle)?;
        plaintext_blocks.push(block_plain);
    }

    plaintext_blocks.reverse();
    let plaintext: Vec<u8> = plaintext_blocks.into_iter().flatten().collect();

    crate::padding::pkcs7_unpad(&plaintext, block_size)
}

fn decrypt_block_with_oracle(
    prev_block: &[u8],
    _cipher_block: &[u8],
    tail: &[u8],
    block_size: usize,
    oracle: &impl Fn(&[u8]) -> bool,
) -> Result<Vec<u8>, CryptopalError> {
    let mut intermediate = vec![0u8; block_size];
    let mut attack_block = vec![0u8; block_size];

    for pad_size in 1..=block_size {
        let pad_byte = pad_size as u8;
        for j in (block_size - pad_size + 1)..block_size {
            attack_block[j] = intermediate[j] ^ pad_byte;
        }

        let target = block_size - pad_size;
        let mut found = false;

        for guess in 0u8..=255 {
            attack_block[target] = guess;
            let mut query = attack_block.clone();
            query.extend_from_slice(tail);
            if oracle(&query) {
                intermediate[target] = guess ^ pad_byte;
                found = true;
                break;
            }
        }

        if !found {
            return Err(CryptopalError::OracleFailed {
                reason: format!("padding oracle failed at pad size {pad_size}"),
            });
        }
    }

    Ok(intermediate
        .iter()
        .zip(prev_block)
        .map(|(&a, &b)| a ^ b)
        .collect())
}
