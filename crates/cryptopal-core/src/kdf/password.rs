use crate::error::CryptopalError;
use crate::types::ByteBuf;
use argon2::{Algorithm, Argon2, Params, Version};
use scrypt::{scrypt, Params as ScryptParams};

/// scrypt cost parameters.
#[derive(Debug, Clone, Copy)]
pub struct ScryptCost {
    pub log_n: u8,
    pub r: u32,
    pub p: u32,
}

impl Default for ScryptCost {
    fn default() -> Self {
        Self {
            log_n: 15,
            r: 8,
            p: 1,
        }
    }
}

/// Derives key material with scrypt.
pub fn scrypt_derive(
    password: &[u8],
    salt: &[u8],
    cost: ScryptCost,
    dk_len: usize,
) -> Result<ByteBuf, CryptopalError> {
    if dk_len == 0 {
        return Err(CryptopalError::InvalidFormat {
            message: "scrypt dk_len must be >= 1".to_owned(),
        });
    }
    let params = ScryptParams::new(cost.log_n, cost.r, cost.p, dk_len).map_err(|e| {
        CryptopalError::InvalidFormat {
            message: format!("invalid scrypt params: {e}"),
        }
    })?;
    let mut out = vec![0u8; dk_len];
    scrypt(password, salt, &params, &mut out).map_err(|e| CryptopalError::InvalidFormat {
        message: format!("scrypt failed: {e}"),
    })?;
    Ok(ByteBuf::from(out))
}

/// Argon2id parameters.
#[derive(Debug, Clone, Copy)]
pub struct Argon2Params {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl Default for Argon2Params {
    fn default() -> Self {
        Self {
            memory_kib: 19_456,
            iterations: 2,
            parallelism: 1,
        }
    }
}

/// Derives key material with Argon2id.
pub fn argon2id_derive(
    password: &[u8],
    salt: &[u8],
    params: Argon2Params,
    dk_len: usize,
) -> Result<ByteBuf, CryptopalError> {
    if salt.len() < 8 {
        return Err(CryptopalError::InvalidFormat {
            message: "Argon2 salt must be at least 8 bytes".to_owned(),
        });
    }
    if dk_len == 0 {
        return Err(CryptopalError::InvalidFormat {
            message: "Argon2 dk_len must be >= 1".to_owned(),
        });
    }
    let params = Params::new(
        params.memory_kib,
        params.iterations,
        params.parallelism,
        Some(dk_len),
    )
    .map_err(|e| CryptopalError::InvalidFormat {
        message: format!("invalid Argon2 params: {e}"),
    })?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = vec![0u8; dk_len];
    argon2
        .hash_password_into(password, salt, &mut out)
        .map_err(|e| CryptopalError::InvalidFormat {
            message: format!("Argon2 failed: {e}"),
        })?;
    Ok(ByteBuf::from(out))
}
