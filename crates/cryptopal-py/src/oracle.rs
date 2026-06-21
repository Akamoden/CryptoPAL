use cryptopal_core::oracle::{CbcPaddingLabOracle, EcbLabOracle};
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyModule};

use crate::error::into_pyerr;
use crate::util::{bytes_from_py, bytes_to_py};

#[pyfunction]
fn ecb_lab_attack(py: Python<'_>, secret: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let secret_bytes = bytes_from_py(secret)?;
    let oracle = EcbLabOracle::random(&secret_bytes).map_err(into_pyerr)?;
    let recovered = oracle.recover_secret().map_err(into_pyerr)?;
    let d = PyDict::new(py);
    d.set_item("recovered", bytes_to_py(py, recovered.as_bytes())?)?;
    d.set_item("expected", bytes_to_py(py, &secret_bytes)?)?;
    d.set_item("success", recovered.as_bytes() == secret_bytes.as_slice())?;
    Ok(d.into())
}

#[pyfunction]
#[pyo3(signature = (secret, prefix=None))]
fn cbc_padding_lab_attack(
    py: Python<'_>,
    secret: &Bound<'_, PyAny>,
    prefix: Option<&Bound<'_, PyAny>>,
) -> PyResult<Py<PyAny>> {
    let secret_bytes = bytes_from_py(secret)?;
    let prefix_bytes = prefix
        .map(bytes_from_py)
        .transpose()?
        .unwrap_or_default();
    let oracle = CbcPaddingLabOracle::random(&secret_bytes).map_err(into_pyerr)?;
    let recovered = oracle
        .recover_secret_with_prefix(&prefix_bytes)
        .map_err(into_pyerr)?;
    let d = PyDict::new(py);
    d.set_item("recovered", bytes_to_py(py, recovered.as_bytes())?)?;
    d.set_item("expected", bytes_to_py(py, &secret_bytes)?)?;
    d.set_item("prefix", bytes_to_py(py, &prefix_bytes)?)?;
    d.set_item("success", recovered.as_bytes() == secret_bytes.as_slice())?;
    Ok(d.into())
}

pub fn register(parent: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = parent.py();
    let m = PyModule::new(py, "oracle")?;
    m.add_function(wrap_pyfunction!(ecb_lab_attack, &m)?)?;
    m.add_function(wrap_pyfunction!(cbc_padding_lab_attack, &m)?)?;
    parent.add_submodule(&m)?;
    py.import("sys")?
        .getattr("modules")?
        .set_item(format!("{}.oracle", parent.name()?), &m)?;
    Ok(())
}
