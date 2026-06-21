use cryptopal_core::asymmetric::{parse_hex, to_hex};
use num_bigint::BigUint;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use crate::error::into_pyerr;

pub fn bytes_from_py(obj: &Bound<'_, PyAny>) -> PyResult<Vec<u8>> {
    obj.extract::<Vec<u8>>()
}

pub fn bytes_to_py(py: Python<'_>, data: &[u8]) -> PyResult<Py<PyAny>> {
    Ok(PyBytes::new(py, data).into_any().unbind())
}

pub fn parse_biguint_hex(s: &str) -> PyResult<BigUint> {
    parse_hex(s.trim()).map_err(into_pyerr)
}

pub fn biguint_to_hex(n: &BigUint) -> String {
    to_hex(n)
}

pub fn fixed_bytes<const N: usize>(data: &[u8], label: &str) -> PyResult<[u8; N]> {
    if data.len() != N {
        return Err(pyo3::exceptions::PyValueError::new_err(format!(
            "{label} must be {N} bytes, got {}",
            data.len()
        )));
    }
    let mut arr = [0u8; N];
    arr.copy_from_slice(data);
    Ok(arr)
}
