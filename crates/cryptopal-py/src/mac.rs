use cryptopal_core::mac::{constant_time_eq, hmac, hmac_verify, MacAlgorithm};
use cryptopal_core::mac::poly1305::poly1305_mac;
use pyo3::prelude::*;
use pyo3::types::PyModule;

use crate::error::parse_str;
use crate::util::{bytes_from_py, bytes_to_py};

#[pyfunction]
#[pyo3(signature = (algorithm, key, data))]
fn hmac_digest(
    py: Python<'_>,
    algorithm: &str,
    key: &Bound<'_, PyAny>,
    data: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let alg: MacAlgorithm = parse_str(algorithm)?;
    let tag = hmac(alg, &bytes_from_py(key)?, &bytes_from_py(data)?);
    bytes_to_py(py, tag.as_bytes())
}

#[pyfunction]
#[pyo3(signature = (algorithm, key, data, tag))]
fn hmac_check(algorithm: &str, key: &Bound<'_, PyAny>, data: &Bound<'_, PyAny>, tag: &Bound<'_, PyAny>) -> PyResult<bool> {
    let alg: MacAlgorithm = parse_str(algorithm)?;
    Ok(hmac_verify(
        alg,
        &bytes_from_py(key)?,
        &bytes_from_py(data)?,
        &bytes_from_py(tag)?,
    ))
}

#[pyfunction]
fn poly1305(key: &Bound<'_, PyAny>, data: &Bound<'_, PyAny>) -> PyResult<Vec<u8>> {
    let key_bytes = bytes_from_py(key)?;
    if key_bytes.len() != 32 {
        return Err(pyo3::exceptions::PyValueError::new_err(
            "Poly1305 key must be 32 bytes",
        ));
    }
    let mut key_arr = [0u8; 32];
    key_arr.copy_from_slice(&key_bytes);
    Ok(poly1305_mac(&bytes_from_py(data)?, &key_arr).to_vec())
}

#[pyfunction]
fn ct_eq(a: &Bound<'_, PyAny>, b: &Bound<'_, PyAny>) -> PyResult<bool> {
    Ok(constant_time_eq(&bytes_from_py(a)?, &bytes_from_py(b)?))
}

pub fn register(parent: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = parent.py();
    let m = PyModule::new(py, "mac")?;
    m.add_function(wrap_pyfunction!(hmac_digest, &m)?)?;
    m.add_function(wrap_pyfunction!(hmac_check, &m)?)?;
    m.add_function(wrap_pyfunction!(poly1305, &m)?)?;
    m.add_function(wrap_pyfunction!(ct_eq, &m)?)?;
    parent.add_submodule(&m)?;
    py.import("sys")?
        .getattr("modules")?
        .set_item(format!("{}.mac", parent.name()?), &m)?;
    Ok(())
}
