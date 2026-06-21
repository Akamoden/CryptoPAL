use cryptopal_core::padding::{pkcs7_pad, pkcs7_unpad, pkcs7_valid};
use pyo3::prelude::*;
use pyo3::types::PyModule;

use crate::error::into_pyerr;
use crate::util::{bytes_from_py, bytes_to_py};

#[pyfunction]
#[pyo3(signature = (data, block_size=16))]
fn pad(py: Python<'_>, data: &Bound<'_, PyAny>, block_size: usize) -> PyResult<Py<PyAny>> {
    let out = pkcs7_pad(&bytes_from_py(data)?, block_size).map_err(into_pyerr)?;
    bytes_to_py(py, out.as_bytes())
}

#[pyfunction]
#[pyo3(signature = (data, block_size=16))]
fn unpad(py: Python<'_>, data: &Bound<'_, PyAny>, block_size: usize) -> PyResult<Py<PyAny>> {
    let out = pkcs7_unpad(&bytes_from_py(data)?, block_size).map_err(into_pyerr)?;
    bytes_to_py(py, out.as_bytes())
}

#[pyfunction]
#[pyo3(signature = (data, block_size=16))]
fn valid(data: &Bound<'_, PyAny>, block_size: usize) -> PyResult<bool> {
    Ok(pkcs7_valid(&bytes_from_py(data)?, block_size))
}

pub fn register(parent: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = parent.py();
    let m = PyModule::new(py, "padding")?;
    m.add_function(wrap_pyfunction!(pad, &m)?)?;
    m.add_function(wrap_pyfunction!(unpad, &m)?)?;
    m.add_function(wrap_pyfunction!(valid, &m)?)?;
    parent.add_submodule(&m)?;
    py.import("sys")?
        .getattr("modules")?
        .set_item(format!("{}.padding", parent.name()?), &m)?;
    Ok(())
}
