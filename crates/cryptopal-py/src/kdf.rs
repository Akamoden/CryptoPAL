use cryptopal_core::kdf::{
    argon2id_derive, hkdf_sha256, pbkdf2_hmac_sha1, pbkdf2_hmac_sha256, scrypt_derive, Argon2Params,
    ScryptCost,
};
use pyo3::prelude::*;
use pyo3::types::PyModule;

use crate::error::into_pyerr;
use crate::util::{bytes_from_py, bytes_to_py};

#[pyfunction]
#[pyo3(signature = (password, salt, iterations, length=32))]
fn pbkdf2_sha256(
    py: Python<'_>,
    password: &Bound<'_, PyAny>,
    salt: &Bound<'_, PyAny>,
    iterations: u32,
    length: usize,
) -> PyResult<Py<PyAny>> {
    let out = pbkdf2_hmac_sha256(
        &bytes_from_py(password)?,
        &bytes_from_py(salt)?,
        iterations,
        length,
    )
    .map_err(into_pyerr)?;
    bytes_to_py(py, out.as_bytes())
}

#[pyfunction]
#[pyo3(signature = (password, salt, iterations, length=32))]
fn pbkdf2_sha1(
    py: Python<'_>,
    password: &Bound<'_, PyAny>,
    salt: &Bound<'_, PyAny>,
    iterations: u32,
    length: usize,
) -> PyResult<Py<PyAny>> {
    let out = pbkdf2_hmac_sha1(
        &bytes_from_py(password)?,
        &bytes_from_py(salt)?,
        iterations,
        length,
    )
    .map_err(into_pyerr)?;
    bytes_to_py(py, out.as_bytes())
}

#[pyfunction]
#[pyo3(signature = (ikm, salt=None, info=None, length=32))]
fn hkdf(
    py: Python<'_>,
    ikm: &Bound<'_, PyAny>,
    salt: Option<&Bound<'_, PyAny>>,
    info: Option<&Bound<'_, PyAny>>,
    length: usize,
) -> PyResult<Py<PyAny>> {
    let salt_ref = salt.map(bytes_from_py).transpose()?;
    let info_bytes = info.map(bytes_from_py).transpose()?.unwrap_or_default();
    let out = hkdf_sha256(
        salt_ref.as_deref(),
        &bytes_from_py(ikm)?,
        &info_bytes,
        length,
    )
    .map_err(into_pyerr)?;
    bytes_to_py(py, out.as_bytes())
}

#[pyfunction]
#[pyo3(signature = (password, salt, log_n=15, r=8, p=1, length=32))]
fn scrypt(
    py: Python<'_>,
    password: &Bound<'_, PyAny>,
    salt: &Bound<'_, PyAny>,
    log_n: u8,
    r: u32,
    p: u32,
    length: usize,
) -> PyResult<Py<PyAny>> {
    let out = scrypt_derive(
        &bytes_from_py(password)?,
        &bytes_from_py(salt)?,
        ScryptCost { log_n, r, p },
        length,
    )
    .map_err(into_pyerr)?;
    bytes_to_py(py, out.as_bytes())
}

#[pyfunction]
#[pyo3(signature = (password, salt, memory_kib=65536, iterations=3, parallelism=4, length=32))]
fn argon2id(
    py: Python<'_>,
    password: &Bound<'_, PyAny>,
    salt: &Bound<'_, PyAny>,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    length: usize,
) -> PyResult<Py<PyAny>> {
    let out = argon2id_derive(
        &bytes_from_py(password)?,
        &bytes_from_py(salt)?,
        Argon2Params {
            memory_kib,
            iterations,
            parallelism,
        },
        length,
    )
    .map_err(into_pyerr)?;
    bytes_to_py(py, out.as_bytes())
}

pub fn register(parent: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = parent.py();
    let m = PyModule::new(py, "kdf")?;
    m.add_function(wrap_pyfunction!(pbkdf2_sha256, &m)?)?;
    m.add_function(wrap_pyfunction!(pbkdf2_sha1, &m)?)?;
    m.add_function(wrap_pyfunction!(hkdf, &m)?)?;
    m.add_function(wrap_pyfunction!(scrypt, &m)?)?;
    m.add_function(wrap_pyfunction!(argon2id, &m)?)?;
    parent.add_submodule(&m)?;
    py.import("sys")?
        .getattr("modules")?
        .set_item(format!("{}.kdf", parent.name()?), &m)?;
    Ok(())
}
