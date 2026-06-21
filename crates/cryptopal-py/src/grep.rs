use cryptopal_core::grep::{detect_encodings, regex_search};
use pyo3::prelude::*;
use pyo3::types::PyModule;

use crate::error::into_pyerr;
use crate::util::bytes_from_py;

#[pyfunction]
fn detect_patterns(data: &Bound<'_, PyAny>) -> PyResult<Vec<String>> {
    Ok(detect_encodings(&bytes_from_py(data)?)
        .into_iter()
        .map(|s| s.trim().to_owned())
        .collect())
}

#[pyfunction]
fn search(data: &Bound<'_, PyAny>, pattern: &str) -> PyResult<Vec<String>> {
    regex_search(&bytes_from_py(data)?, pattern).map_err(|e| into_pyerr(e.into()))
}

pub fn register(parent: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = parent.py();
    let m = PyModule::new(py, "grep")?;
    m.add_function(wrap_pyfunction!(detect_patterns, &m)?)?;
    m.add_function(wrap_pyfunction!(search, &m)?)?;
    parent.add_submodule(&m)?;
    py.import("sys")?
        .getattr("modules")?
        .set_item(format!("{}.grep", parent.name()?), &m)?;
    Ok(())
}
