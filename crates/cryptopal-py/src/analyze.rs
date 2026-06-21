use cryptopal_core::analyze;
use pyo3::prelude::*;
use pyo3::types::PyModule;

use crate::util::bytes_from_py;

#[pyfunction]
#[pyo3(signature = (data, min_len=4))]
fn strings(data: &Bound<'_, PyAny>, min_len: usize) -> PyResult<Vec<String>> {
    Ok(analyze::extract_strings(&bytes_from_py(data)?, min_len))
}

#[pyfunction]
fn entropy(data: &Bound<'_, PyAny>) -> PyResult<f64> {
    Ok(analyze::entropy(&bytes_from_py(data)?))
}

#[pyfunction]
fn analyze_bytes(py: Python<'_>, data: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let report = analyze::analyze(&bytes_from_py(data)?);
    let d = pyo3::types::PyDict::new(py);
    d.set_item("file_type", report.file_type.label())?;
    d.set_item("size", report.size)?;
    d.set_item("entropy", report.entropy)?;
    d.set_item("entropy_label", report.entropy_label)?;
    Ok(d.into())
}

#[pyfunction]
#[pyo3(signature = (data, rows=32))]
fn hex_preview(data: &Bound<'_, PyAny>, rows: usize) -> PyResult<String> {
    Ok(analyze::hex_preview(&bytes_from_py(data)?, rows))
}

#[pyfunction]
fn byte_frequency(py: Python<'_>, data: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let freq = analyze::byte_frequency(&bytes_from_py(data)?);
    let list = pyo3::types::PyList::empty(py);
    for (byte, count) in freq {
        let pair = pyo3::types::PyList::empty(py);
        pair.append(byte)?;
        pair.append(count)?;
        list.append(pair)?;
    }
    Ok(list.into())
}

#[pyfunction]
#[pyo3(signature = (data, block_size=256, threshold=7.0))]
fn high_entropy_blocks(
    py: Python<'_>,
    data: &Bound<'_, PyAny>,
    block_size: usize,
    threshold: f64,
) -> PyResult<Py<PyAny>> {
    let blocks = analyze::high_entropy_blocks(&bytes_from_py(data)?, block_size, threshold);
    let list = pyo3::types::PyList::empty(py);
    for (offset, ent) in blocks {
        let pair = pyo3::types::PyList::empty(py);
        pair.append(offset)?;
        pair.append(ent)?;
        list.append(pair)?;
    }
    Ok(list.into())
}

pub fn register(parent: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = parent.py();
    let m = PyModule::new(py, "analyze")?;
    m.add_function(wrap_pyfunction!(strings, &m)?)?;
    m.add_function(wrap_pyfunction!(entropy, &m)?)?;
    m.add_function(wrap_pyfunction!(analyze_bytes, &m)?)?;
    m.add_function(wrap_pyfunction!(hex_preview, &m)?)?;
    m.add_function(wrap_pyfunction!(byte_frequency, &m)?)?;
    m.add_function(wrap_pyfunction!(high_entropy_blocks, &m)?)?;
    parent.add_submodule(&m)?;
    py.import("sys")?
        .getattr("modules")?
        .set_item(format!("{}.analyze", parent.name()?), &m)?;
    Ok(())
}
