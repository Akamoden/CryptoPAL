use cryptopal_core::symmetric::{
    aes_block as core_aes_block,
    aes_gcm_decrypt as core_aes_gcm_decrypt,
    aes_gcm_decrypt_tracked as core_aes_gcm_decrypt_tracked,
    aes_gcm_encrypt as core_aes_gcm_encrypt,
    aes_gcm_encrypt_tracked as core_aes_gcm_encrypt_tracked,
    chacha20_poly1305_decrypt as core_chacha_decrypt,
    chacha20_poly1305_encrypt as core_chacha_encrypt,
    AesBlockParams, AesGcmParams, ChaCha20Poly1305Params, CipherDirection, GcmNonceTracker,
    BlockMode, PaddingMode,
};
use cryptopal_core::types::{Iv, Key, KeyAlgorithm};
use pyo3::prelude::*;
use pyo3::types::PyModule;

use crate::error::into_pyerr;
use crate::util::{bytes_from_py, bytes_to_py, fixed_bytes};

#[pyclass(name = "GcmNonceTracker")]
pub struct PyGcmNonceTracker {
    inner: GcmNonceTracker,
}

#[pymethods]
impl PyGcmNonceTracker {
    #[new]
    fn new() -> Self {
        Self {
            inner: GcmNonceTracker::new(),
        }
    }

    fn reset(&mut self) {
        self.inner.reset();
    }

    fn __len__(&self) -> usize {
        self.inner.len()
    }
}

#[pyfunction]
#[pyo3(signature = (key, mode, direction, data, iv=None, padding="none"))]
fn aes_block(
    py: Python<'_>,
    key: &Bound<'_, PyAny>,
    mode: &str,
    direction: &str,
    data: &Bound<'_, PyAny>,
    iv: Option<&Bound<'_, PyAny>>,
    padding: &str,
) -> PyResult<Py<PyAny>> {
    let key_bytes = bytes_from_py(key)?;
    let key_alg = if key_bytes.len() == 16 {
        KeyAlgorithm::Aes128
    } else if key_bytes.len() == 32 {
        KeyAlgorithm::Aes256
    } else {
        return Err(pyo3::exceptions::PyValueError::new_err(
            "AES key must be 16 or 32 bytes",
        ));
    };
    let block_mode = parse_block_mode(mode)?;
    let cipher_dir = parse_cipher_direction(direction)?;
    let pad_mode = parse_padding_mode(padding)?;
    let iv_val = match iv {
        Some(v) => Some(Iv::from_slice(&bytes_from_py(v)?).map_err(into_pyerr)?),
        None => None,
    };
    let params = AesBlockParams {
        key: Key::new(key_alg, &key_bytes).map_err(into_pyerr)?,
        mode: block_mode,
        iv: iv_val,
        padding: pad_mode,
    };
    let out = core_aes_block(cipher_dir, &params, &bytes_from_py(data)?).map_err(into_pyerr)?;
    bytes_to_py(py, out.as_bytes())
}

#[pyfunction]
#[pyo3(signature = (key, data, nonce, aad=None, tracker=None))]
fn aes_gcm_encrypt(
    py: Python<'_>,
    key: &Bound<'_, PyAny>,
    data: &Bound<'_, PyAny>,
    nonce: &Bound<'_, PyAny>,
    aad: Option<&Bound<'_, PyAny>>,
    tracker: Option<PyRefMut<'_, PyGcmNonceTracker>>,
) -> PyResult<Py<PyAny>> {
    let params = aes_gcm_params(key, nonce, aad)?;
    let plaintext = bytes_from_py(data)?;
    let out = if let Some(mut t) = tracker {
        core_aes_gcm_encrypt_tracked(&mut t.inner, &params, &plaintext).map_err(into_pyerr)?
    } else {
        core_aes_gcm_encrypt(&params, &plaintext).map_err(into_pyerr)?
    };
    bytes_to_py(py, out.as_bytes())
}

#[pyfunction]
#[pyo3(signature = (key, payload, nonce, aad=None, tracker=None))]
fn aes_gcm_decrypt(
    py: Python<'_>,
    key: &Bound<'_, PyAny>,
    payload: &Bound<'_, PyAny>,
    nonce: &Bound<'_, PyAny>,
    aad: Option<&Bound<'_, PyAny>>,
    tracker: Option<PyRefMut<'_, PyGcmNonceTracker>>,
) -> PyResult<Py<PyAny>> {
    let params = aes_gcm_params(key, nonce, aad)?;
    let payload_bytes = bytes_from_py(payload)?;
    let out = if let Some(mut t) = tracker {
        core_aes_gcm_decrypt_tracked(&mut t.inner, &params, &payload_bytes).map_err(into_pyerr)?
    } else {
        core_aes_gcm_decrypt(&params, &payload_bytes).map_err(into_pyerr)?
    };
    bytes_to_py(py, out.as_bytes())
}

#[pyfunction]
#[pyo3(signature = (key, data, nonce, aad=None))]
fn chacha20_poly1305_encrypt(
    py: Python<'_>,
    key: &Bound<'_, PyAny>,
    data: &Bound<'_, PyAny>,
    nonce: &Bound<'_, PyAny>,
    aad: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyAny>> {
    let params = chacha_params(key, nonce, aad)?;
    let out =
        core_chacha_encrypt(&params, &bytes_from_py(data)?).map_err(into_pyerr)?;
    bytes_to_py(py, out.as_bytes())
}

#[pyfunction]
#[pyo3(signature = (key, payload, nonce, aad=None))]
fn chacha20_poly1305_decrypt(
    py: Python<'_>,
    key: &Bound<'_, PyAny>,
    payload: &Bound<'_, PyAny>,
    nonce: &Bound<'_, PyAny>,
    aad: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyAny>> {
    let params = chacha_params(key, nonce, aad)?;
    let out = core_chacha_decrypt(&params, &bytes_from_py(payload)?).map_err(into_pyerr)?;
    bytes_to_py(py, out.as_bytes())
}

fn aes_gcm_params(
    key: &Bound<'_, PyAny>,
    nonce: &Bound<'_, PyAny>,
    aad: Option<&Bound<'_, PyAny>>,
) -> PyResult<AesGcmParams> {
    let key_bytes = bytes_from_py(key)?;
    let key_alg = if key_bytes.len() == 16 {
        KeyAlgorithm::Aes128
    } else if key_bytes.len() == 32 {
        KeyAlgorithm::Aes256
    } else {
        return Err(pyo3::exceptions::PyValueError::new_err(
            "AES-GCM key must be 16 or 32 bytes",
        ));
    };
    Ok(AesGcmParams {
        key: Key::new(key_alg, &key_bytes).map_err(into_pyerr)?,
        nonce: fixed_bytes::<12>(&bytes_from_py(nonce)?, "nonce")?,
        aad: aad.map(bytes_from_py).transpose()?.unwrap_or_default(),
    })
}

fn chacha_params(
    key: &Bound<'_, PyAny>,
    nonce: &Bound<'_, PyAny>,
    aad: Option<&Bound<'_, PyAny>>,
) -> PyResult<ChaCha20Poly1305Params> {
    Ok(ChaCha20Poly1305Params {
        key: fixed_bytes::<32>(&bytes_from_py(key)?, "ChaCha20 key")?,
        nonce: fixed_bytes::<12>(&bytes_from_py(nonce)?, "nonce")?,
        aad: aad.map(bytes_from_py).transpose()?.unwrap_or_default(),
    })
}

fn parse_block_mode(s: &str) -> PyResult<BlockMode> {
    match s.to_ascii_lowercase().as_str() {
        "ecb" => Ok(BlockMode::Ecb),
        "cbc" => Ok(BlockMode::Cbc),
        "ctr" => Ok(BlockMode::Ctr),
        _ => Err(pyo3::exceptions::PyValueError::new_err(format!(
            "unknown block mode '{s}'"
        ))),
    }
}

fn parse_cipher_direction(s: &str) -> PyResult<CipherDirection> {
    match s.to_ascii_lowercase().as_str() {
        "enc" | "encrypt" => Ok(CipherDirection::Encrypt),
        "dec" | "decrypt" => Ok(CipherDirection::Decrypt),
        _ => Err(pyo3::exceptions::PyValueError::new_err(format!(
            "unknown direction '{s}'"
        ))),
    }
}

fn parse_padding_mode(s: &str) -> PyResult<PaddingMode> {
    match s.to_ascii_lowercase().as_str() {
        "none" => Ok(PaddingMode::None),
        "pkcs7" => Ok(PaddingMode::Pkcs7),
        _ => Err(pyo3::exceptions::PyValueError::new_err(format!(
            "unknown padding '{s}'"
        ))),
    }
}

pub fn register(parent: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = parent.py();
    let m = PyModule::new(py, "symmetric")?;
    m.add_class::<PyGcmNonceTracker>()?;
    m.add_function(wrap_pyfunction!(aes_block, &m)?)?;
    m.add_function(wrap_pyfunction!(aes_gcm_encrypt, &m)?)?;
    m.add_function(wrap_pyfunction!(aes_gcm_decrypt, &m)?)?;
    m.add_function(wrap_pyfunction!(chacha20_poly1305_encrypt, &m)?)?;
    m.add_function(wrap_pyfunction!(chacha20_poly1305_decrypt, &m)?)?;
    parent.add_submodule(&m)?;
    py.import("sys")?
        .getattr("modules")?
        .set_item(format!("{}.symmetric", parent.name()?), &m)?;
    Ok(())
}
