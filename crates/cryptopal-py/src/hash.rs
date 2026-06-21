use cryptopal_core::hash::{hash, hash_hex, HashAlgorithm};
use pyo3::prelude::*;
use pyo3::types::PyModule;

use crate::error::parse_str;
use crate::util::{bytes_from_py, bytes_to_py};

#[pyfunction]
#[pyo3(signature = (algorithm, data))]
fn digest(py: Python<'_>, algorithm: &str, data: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let alg: HashAlgorithm = parse_str(algorithm)?;
    let bytes = bytes_from_py(data)?;
    bytes_to_py(py, hash(alg, &bytes).as_bytes())
}

#[pyfunction]
#[pyo3(signature = (algorithm, data))]
fn digest_hex(algorithm: &str, data: &Bound<'_, PyAny>) -> PyResult<String> {
    let alg: HashAlgorithm = parse_str(algorithm)?;
    let bytes = bytes_from_py(data)?;
    Ok(hash_hex(alg, &bytes))
}

pub fn register(parent: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = parent.py();
    let m = PyModule::new(py, "hash")?;
    m.add_function(wrap_pyfunction!(digest, &m)?)?;
    m.add_function(wrap_pyfunction!(digest_hex, &m)?)?;
    parent.add_submodule(&m)?;
    py.import("sys")?
        .getattr("modules")?
        .set_item(format!("{}.hash", parent.name()?), &m)?;
    Ok(())
}
