use super::{AesBlockParams, BlockMode, CipherDirection, PaddingMode};
use crate::error::CryptopalError;
use crate::padding::{pkcs7_pad, pkcs7_unpad};
use crate::types::{ByteBuf, Iv, Key, KeyAlgorithm};
use aes::cipher::{
    generic_array::GenericArray,
    BlockDecrypt, BlockDecryptMut, BlockEncrypt, BlockEncryptMut, KeyIvInit, KeyInit,
};
use aes::{Aes128, Aes256};
use cbc::{Decryptor as CbcDecryptor, Encryptor as CbcEncryptor};
use ctr::cipher::StreamCipher;
use ctr::Ctr128BE;

const BLOCK: usize = 16;

type Aes128CbcEnc = CbcEncryptor<Aes128>;
type Aes128CbcDec = CbcDecryptor<Aes128>;
type Aes256CbcEnc = CbcEncryptor<Aes256>;
type Aes256CbcDec = CbcDecryptor<Aes256>;
type Aes128Ctr = Ctr128BE<Aes128>;
type Aes256Ctr = Ctr128BE<Aes256>;

/// Encrypt or decrypt with AES in the given block mode.
pub fn aes_block(
    direction: CipherDirection,
    params: &AesBlockParams,
    data: &[u8],
) -> Result<ByteBuf, CryptopalError> {
    match params.key.algorithm() {
        KeyAlgorithm::Aes128 => dispatch_aes128(direction, params, data),
        KeyAlgorithm::Aes256 => dispatch_aes256(direction, params, data),
        KeyAlgorithm::XorRepeating => Err(CryptopalError::InvalidKey {
            algorithm: KeyAlgorithm::XorRepeating,
            expected_len: 16,
            actual_len: params.key.as_bytes().len(),
        }),
    }
}

/// Generates a random 16-byte IV suitable for AES-CBC/CTR.
pub fn random_iv() -> Result<Iv, CryptopalError> {
    let mut bytes = [0u8; BLOCK];
    rand::fill(&mut bytes);
    Iv::from_slice(&bytes)
}

/// AES-128 ECB decrypt with optional PKCS#7 unpadding.
pub fn aes128_ecb_decrypt(
    key: &Key,
    ciphertext: &[u8],
    padding: PaddingMode,
) -> Result<ByteBuf, CryptopalError> {
    aes_block(
        CipherDirection::Decrypt,
        &AesBlockParams {
            key: key.clone(),
            mode: BlockMode::Ecb,
            iv: None,
            padding,
        },
        ciphertext,
    )
}

/// AES-128 ECB encrypt with optional PKCS#7 padding.
pub fn aes128_ecb_encrypt(
    key: &Key,
    plaintext: &[u8],
    padding: PaddingMode,
) -> Result<ByteBuf, CryptopalError> {
    aes_block(
        CipherDirection::Encrypt,
        &AesBlockParams {
            key: key.clone(),
            mode: BlockMode::Ecb,
            iv: None,
            padding,
        },
        plaintext,
    )
}

/// AES-128 CBC decrypt with optional PKCS#7 unpadding.
pub fn aes128_cbc_decrypt(
    key: &Key,
    iv: &Iv,
    ciphertext: &[u8],
    padding: PaddingMode,
) -> Result<ByteBuf, CryptopalError> {
    aes_block(
        CipherDirection::Decrypt,
        &AesBlockParams {
            key: key.clone(),
            mode: BlockMode::Cbc,
            iv: Some(*iv),
            padding,
        },
        ciphertext,
    )
}

/// AES-128 CBC encrypt with optional PKCS#7 padding.
pub fn aes128_cbc_encrypt(
    key: &Key,
    iv: &Iv,
    plaintext: &[u8],
    padding: PaddingMode,
) -> Result<ByteBuf, CryptopalError> {
    aes_block(
        CipherDirection::Encrypt,
        &AesBlockParams {
            key: key.clone(),
            mode: BlockMode::Cbc,
            iv: Some(*iv),
            padding,
        },
        plaintext,
    )
}

/// AES-128 CTR encrypt/decrypt (same operation; padding ignored).
pub fn aes128_ctr_crypt(key: &Key, iv: &Iv, data: &[u8]) -> Result<ByteBuf, CryptopalError> {
    aes_block(
        CipherDirection::Encrypt,
        &AesBlockParams {
            key: key.clone(),
            mode: BlockMode::Ctr,
            iv: Some(*iv),
            padding: PaddingMode::None,
        },
        data,
    )
}

/// AES-256 ECB decrypt.
pub fn aes256_ecb_decrypt(
    key: &Key,
    ciphertext: &[u8],
    padding: PaddingMode,
) -> Result<ByteBuf, CryptopalError> {
    aes_block(
        CipherDirection::Decrypt,
        &AesBlockParams {
            key: key.clone(),
            mode: BlockMode::Ecb,
            iv: None,
            padding,
        },
        ciphertext,
    )
}

/// AES-256 ECB encrypt.
pub fn aes256_ecb_encrypt(
    key: &Key,
    plaintext: &[u8],
    padding: PaddingMode,
) -> Result<ByteBuf, CryptopalError> {
    aes_block(
        CipherDirection::Encrypt,
        &AesBlockParams {
            key: key.clone(),
            mode: BlockMode::Ecb,
            iv: None,
            padding,
        },
        plaintext,
    )
}

/// AES-256 CBC decrypt.
pub fn aes256_cbc_decrypt(
    key: &Key,
    iv: &Iv,
    ciphertext: &[u8],
    padding: PaddingMode,
) -> Result<ByteBuf, CryptopalError> {
    aes_block(
        CipherDirection::Decrypt,
        &AesBlockParams {
            key: key.clone(),
            mode: BlockMode::Cbc,
            iv: Some(*iv),
            padding,
        },
        ciphertext,
    )
}

/// AES-256 CBC encrypt.
pub fn aes256_cbc_encrypt(
    key: &Key,
    iv: &Iv,
    plaintext: &[u8],
    padding: PaddingMode,
) -> Result<ByteBuf, CryptopalError> {
    aes_block(
        CipherDirection::Encrypt,
        &AesBlockParams {
            key: key.clone(),
            mode: BlockMode::Cbc,
            iv: Some(*iv),
            padding,
        },
        plaintext,
    )
}

/// AES-256 CTR encrypt/decrypt.
pub fn aes256_ctr_crypt(key: &Key, iv: &Iv, data: &[u8]) -> Result<ByteBuf, CryptopalError> {
    aes_block(
        CipherDirection::Encrypt,
        &AesBlockParams {
            key: key.clone(),
            mode: BlockMode::Ctr,
            iv: Some(*iv),
            padding: PaddingMode::None,
        },
        data,
    )
}

fn dispatch_aes128(
    direction: CipherDirection,
    params: &AesBlockParams,
    data: &[u8],
) -> Result<ByteBuf, CryptopalError> {
    match params.mode {
        BlockMode::Ecb => ecb_crypt::<Aes128>(direction, params, data),
        BlockMode::Cbc => cbc_crypt128(direction, params, data),
        BlockMode::Ctr => ctr_crypt128(params, data),
    }
}

fn dispatch_aes256(
    direction: CipherDirection,
    params: &AesBlockParams,
    data: &[u8],
) -> Result<ByteBuf, CryptopalError> {
    match params.mode {
        BlockMode::Ecb => ecb_crypt::<Aes256>(direction, params, data),
        BlockMode::Cbc => cbc_crypt256(direction, params, data),
        BlockMode::Ctr => ctr_crypt256(params, data),
    }
}

fn ecb_crypt<AesAlg>(
    direction: CipherDirection,
    params: &AesBlockParams,
    data: &[u8],
) -> Result<ByteBuf, CryptopalError>
where
    AesAlg: BlockEncrypt + BlockDecrypt + KeyInit,
{
    let cipher = AesAlg::new(GenericArray::from_slice(params.key.as_bytes()));
    let input = prepare_input(direction, params.padding, data)?;
    ensure_block_aligned(input.as_bytes(), BLOCK)?;

    let mut buf = input.into_vec();
    match direction {
        CipherDirection::Encrypt => {
            for chunk in buf.chunks_mut(BLOCK) {
                let block = GenericArray::from_mut_slice(chunk);
                cipher.encrypt_block(block);
            }
        }
        CipherDirection::Decrypt => {
            for chunk in buf.chunks_mut(BLOCK) {
                let block = GenericArray::from_mut_slice(chunk);
                cipher.decrypt_block(block);
            }
        }
    }
    finalize_output(direction, params.padding, ByteBuf(buf))
}

fn cbc_crypt128(
    direction: CipherDirection,
    params: &AesBlockParams,
    data: &[u8],
) -> Result<ByteBuf, CryptopalError> {
    use aes::cipher::block_padding::NoPadding;

    let iv = params
        .iv
        .ok_or(CryptopalError::MissingIv { mode: BlockMode::Cbc })?;
    let key = GenericArray::from_slice(params.key.as_bytes());
    let iv_arr = GenericArray::from_slice(iv.as_bytes());

    match direction {
        CipherDirection::Encrypt => {
            let input = prepare_input(direction, params.padding, data)?;
            ensure_block_aligned(input.as_bytes(), BLOCK)?;
            let mut buf = input.into_vec();
            let len = buf.len();
            let cipher = Aes128CbcEnc::new(key, iv_arr);
            cipher
                .encrypt_padded_mut::<NoPadding>(&mut buf, len)
                .map_err(|_| CryptopalError::Decrypt {
                    mode: BlockMode::Cbc,
                    reason: "encrypt failed".to_owned(),
                })?;
            Ok(ByteBuf(buf))
        }
        CipherDirection::Decrypt => {
            ensure_block_aligned(data, BLOCK)?;
            let mut buf = data.to_vec();
            let cipher = Aes128CbcDec::new(key, iv_arr);
            let pt_len = cipher
                .decrypt_padded_mut::<NoPadding>(&mut buf)
                .map_err(|_| CryptopalError::Decrypt {
                    mode: BlockMode::Cbc,
                    reason: "decrypt failed".to_owned(),
                })?
                .len();
            buf.truncate(pt_len);
            finalize_output(direction, params.padding, ByteBuf(buf))
        }
    }
}

fn cbc_crypt256(
    direction: CipherDirection,
    params: &AesBlockParams,
    data: &[u8],
) -> Result<ByteBuf, CryptopalError> {
    use aes::cipher::block_padding::NoPadding;

    let iv = params
        .iv
        .ok_or(CryptopalError::MissingIv { mode: BlockMode::Cbc })?;
    let key = GenericArray::from_slice(params.key.as_bytes());
    let iv_arr = GenericArray::from_slice(iv.as_bytes());

    match direction {
        CipherDirection::Encrypt => {
            let input = prepare_input(direction, params.padding, data)?;
            ensure_block_aligned(input.as_bytes(), BLOCK)?;
            let mut buf = input.into_vec();
            let len = buf.len();
            let cipher = Aes256CbcEnc::new(key, iv_arr);
            cipher
                .encrypt_padded_mut::<NoPadding>(&mut buf, len)
                .map_err(|_| CryptopalError::Decrypt {
                    mode: BlockMode::Cbc,
                    reason: "encrypt failed".to_owned(),
                })?;
            Ok(ByteBuf(buf))
        }
        CipherDirection::Decrypt => {
            ensure_block_aligned(data, BLOCK)?;
            let mut buf = data.to_vec();
            let cipher = Aes256CbcDec::new(key, iv_arr);
            let pt_len = cipher
                .decrypt_padded_mut::<NoPadding>(&mut buf)
                .map_err(|_| CryptopalError::Decrypt {
                    mode: BlockMode::Cbc,
                    reason: "decrypt failed".to_owned(),
                })?
                .len();
            buf.truncate(pt_len);
            finalize_output(direction, params.padding, ByteBuf(buf))
        }
    }
}

fn ctr_crypt128(params: &AesBlockParams, data: &[u8]) -> Result<ByteBuf, CryptopalError> {
    let iv = params
        .iv
        .ok_or(CryptopalError::MissingIv { mode: BlockMode::Ctr })?;
    let mut buf = data.to_vec();
    let mut cipher = Aes128Ctr::new(
        GenericArray::from_slice(params.key.as_bytes()),
        GenericArray::from_slice(iv.as_bytes()),
    );
    cipher.apply_keystream(&mut buf);
    Ok(ByteBuf(buf))
}

fn ctr_crypt256(params: &AesBlockParams, data: &[u8]) -> Result<ByteBuf, CryptopalError> {
    let iv = params
        .iv
        .ok_or(CryptopalError::MissingIv { mode: BlockMode::Ctr })?;
    let mut buf = data.to_vec();
    let mut cipher = Aes256Ctr::new(
        GenericArray::from_slice(params.key.as_bytes()),
        GenericArray::from_slice(iv.as_bytes()),
    );
    cipher.apply_keystream(&mut buf);
    Ok(ByteBuf(buf))
}

fn prepare_input(
    direction: CipherDirection,
    padding: PaddingMode,
    data: &[u8],
) -> Result<ByteBuf, CryptopalError> {
    match (direction, padding) {
        (CipherDirection::Encrypt, PaddingMode::Pkcs7) => pkcs7_pad(data, BLOCK),
        (CipherDirection::Encrypt, PaddingMode::None) => {
            ensure_block_aligned(data, BLOCK)?;
            Ok(ByteBuf::from_slice(data))
        }
        (CipherDirection::Decrypt, _) => {
            ensure_block_aligned(data, BLOCK)?;
            Ok(ByteBuf::from_slice(data))
        }
    }
}

fn finalize_output(
    direction: CipherDirection,
    padding: PaddingMode,
    data: ByteBuf,
) -> Result<ByteBuf, CryptopalError> {
    match (direction, padding) {
        (CipherDirection::Decrypt, PaddingMode::Pkcs7) => pkcs7_unpad(data.as_bytes(), BLOCK),
        _ => Ok(data),
    }
}

fn ensure_block_aligned(data: &[u8], block_size: usize) -> Result<(), CryptopalError> {
    if !data.len().is_multiple_of(block_size) {
        return Err(CryptopalError::InvalidBlockSize {
            expected: block_size,
            actual: data.len(),
        });
    }
    Ok(())
}
