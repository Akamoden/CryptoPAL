use cryptopal_core::classic::{
    crack_repeating_key_xor, detect_ecb, english_score, hamming_distance, xor_apply, xor_brute,
};
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList, PyModule};

use crate::error::into_pyerr;
use crate::util::bytes_from_py;

#[pyfunction]
fn hamming(a: &Bound<'_, PyAny>, b: &Bound<'_, PyAny>) -> PyResult<u32> {
    hamming_distance(&bytes_from_py(a)?, &bytes_from_py(b)?).map_err(into_pyerr)
}

#[pyfunction]
fn score_english(data: &Bound<'_, PyAny>) -> PyResult<f64> {
    Ok(english_score(&bytes_from_py(data)?).value())
}

#[pyfunction]
fn xor(data: &Bound<'_, PyAny>, key: &Bound<'_, PyAny>) -> PyResult<Vec<u8>> {
    Ok(xor_apply(&bytes_from_py(data)?, &bytes_from_py(key)?).into_vec())
}

#[pyfunction]
#[pyo3(signature = (data, limit=256))]
fn xor_bruteforce(py: Python<'_>, data: &Bound<'_, PyAny>, limit: usize) -> PyResult<Py<PyAny>> {
    let hits = xor_brute(&bytes_from_py(data)?, limit);
    let list = PyList::empty(py);
    for hit in hits {
        let d = PyDict::new(py);
        d.set_item("key", hit.key)?;
        d.set_item("score", hit.score.value())?;
        d.set_item("plaintext", hit.plaintext.as_bytes())?;
        list.append(d)?;
    }
    Ok(list.into())
}

#[pyfunction]
#[pyo3(signature = (data, block_size=16))]
fn ecb_detect(data: &Bound<'_, PyAny>, block_size: usize) -> PyResult<bool> {
    Ok(detect_ecb(&bytes_from_py(data)?, block_size).likely_ecb)
}

#[pyfunction]
#[pyo3(signature = (data, min_key=2, max_key=40))]
fn repeating_key_xor(
    py: Python<'_>,
    data: &Bound<'_, PyAny>,
    min_key: usize,
    max_key: usize,
) -> PyResult<Py<PyAny>> {
    let result =
        crack_repeating_key_xor(&bytes_from_py(data)?, &(min_key..=max_key)).map_err(into_pyerr)?;
    let d = PyDict::new(py);
    d.set_item("key_size", result.key_size)?;
    d.set_item("key", result.key.as_bytes())?;
    d.set_item("plaintext", result.plaintext.as_bytes())?;
    d.set_item("score", result.score)?;
    Ok(d.into())
}

pub fn register(parent: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = parent.py();
    let m = PyModule::new(py, "classic")?;
    m.add_function(wrap_pyfunction!(hamming, &m)?)?;
    m.add_function(wrap_pyfunction!(score_english, &m)?)?;
    m.add_function(wrap_pyfunction!(xor, &m)?)?;
    m.add_function(wrap_pyfunction!(xor_bruteforce, &m)?)?;
    m.add_function(wrap_pyfunction!(ecb_detect, &m)?)?;
    m.add_function(wrap_pyfunction!(repeating_key_xor, &m)?)?;
    parent.add_submodule(&m)?;
    py.import("sys")?
        .getattr("modules")?
        .set_item(format!("{}.classic", parent.name()?), &m)?;
    Ok(())
}
