use crate::error::{CryptopalError, PaddingError};
use crate::types::ByteBuf;

const AES_BLOCK_SIZE: usize = 16;

/// Applies PKCS#7 padding to reach a multiple of `block_size`.
pub fn pkcs7_pad(data: &[u8], block_size: usize) -> Result<ByteBuf, CryptopalError> {
    if block_size == 0 || block_size > 255 {
        return Err(CryptopalError::Padding(PaddingError::BadPaddingByte {
            value: block_size as u8,
        }));
    }
    let pad_len = block_size - (data.len() % block_size);
    let pad_byte = pad_len as u8;
    let mut out = Vec::with_capacity(data.len() + pad_len);
    out.extend_from_slice(data);
    out.extend(std::iter::repeat_n(pad_byte, pad_len));
    Ok(ByteBuf(out))
}

/// Returns `true` when `data` ends with valid PKCS#7 padding.
pub fn pkcs7_valid(data: &[u8], block_size: usize) -> bool {
    pkcs7_unpad(data, block_size).is_ok()
}

/// Removes PKCS#7 padding and validates all padding bytes.
pub fn pkcs7_unpad(data: &[u8], block_size: usize) -> Result<ByteBuf, CryptopalError> {
    if data.is_empty() {
        return Err(PaddingError::EmptyInput.into());
    }
    if !data.len().is_multiple_of(block_size) {
        return Err(CryptopalError::InvalidBlockSize {
            expected: block_size,
            actual: data.len(),
        });
    }
    let pad_len = *data
        .last()
        .ok_or(PaddingError::EmptyInput)? as usize;
    if pad_len == 0 || pad_len > block_size || pad_len > data.len() {
        return Err(CryptopalError::Padding(PaddingError::BadPaddingByte {
            value: pad_len as u8,
        }));
    }
    let unpadded_len = data.len() - pad_len;
    if !data[unpadded_len..]
        .iter()
        .all(|&b| b == pad_len as u8)
    {
        return Err(CryptopalError::Padding(PaddingError::BadPaddingByte {
            value: pad_len as u8,
        }));
    }
    Ok(ByteBuf(data[..unpadded_len].to_vec()))
}

/// AES block size (16 bytes) — convenience for callers.
pub fn aes_block_size() -> usize {
    AES_BLOCK_SIZE
}
