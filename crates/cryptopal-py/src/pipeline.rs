use cryptopal_core::pipeline::{
    format_print_step, parse_pipeline, run_pipeline, step_preview, PipelineStep,
};
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList, PyModule};

use crate::error::into_pyerr;
use crate::util::{bytes_from_py, bytes_to_py};

type PipelineRunResult = Result<(Vec<u8>, Vec<String>, Vec<String>), cryptopal_core::error::CryptopalError>;

fn is_print_step(step: &str) -> bool {
    matches!(step, ">hex" | ">b64" | ">ascii")
}

fn run_pipeline_steps(mut buf: Vec<u8>, pipeline: &str) -> PipelineRunResult {
    let mut prints = Vec::new();
    let mut previews = Vec::new();
    for step in pipeline.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let parsed = parse_pipeline(step)?;
        let step_ref = parsed.first().ok_or(cryptopal_core::error::CryptopalError::Pipeline {
            step: step.to_owned(),
            message: "empty step".to_owned(),
        })?;
        if let Some(line) = format_print_step(step_ref, &buf) {
            prints.push(line);
        }
        buf = run_pipeline(&buf, std::slice::from_ref(step_ref))?;
        if !is_print_step(step) {
            previews.push(step_preview(step, &buf));
        }
    }
    Ok((buf, prints, previews))
}

#[pyfunction]
fn convert(py: Python<'_>, data: &Bound<'_, PyAny>, pipeline: &str) -> PyResult<Py<PyAny>> {
    let (buf, prints, previews) =
        run_pipeline_steps(bytes_from_py(data)?, pipeline).map_err(into_pyerr)?;

    let d = PyDict::new(py);
    d.set_item("output", bytes_to_py(py, &buf)?)?;
    let print_list = PyList::empty(py);
    for line in prints {
        print_list.append(line)?;
    }
    d.set_item("prints", print_list)?;
    let preview_list = PyList::empty(py);
    for line in previews {
        preview_list.append(line)?;
    }
    d.set_item("previews", preview_list)?;
    Ok(d.into())
}

#[pyfunction]
fn convert_bytes(py: Python<'_>, data: &Bound<'_, PyAny>, pipeline: &str) -> PyResult<Py<PyAny>> {
    let (buf, _, _) = run_pipeline_steps(bytes_from_py(data)?, pipeline).map_err(into_pyerr)?;
    bytes_to_py(py, &buf)
}

#[pyfunction]
fn format_as(data: &Bound<'_, PyAny>, fmt: &str) -> PyResult<String> {
    let bytes = bytes_from_py(data)?;
    let step = match fmt {
        "hex" | ">hex" => PipelineStep::PrintHex,
        "b64" | ">b64" => PipelineStep::PrintB64,
        "ascii" | ">ascii" => PipelineStep::PrintAscii,
        _ => {
            return Err(pyo3::exceptions::PyValueError::new_err(
                "format must be hex, b64, or ascii",
            ));
        }
    };
    format_print_step(&step, &bytes).ok_or_else(|| {
        pyo3::exceptions::PyValueError::new_err("unsupported format step")
    })
}

pub fn register(parent: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = parent.py();
    let m = PyModule::new(py, "pipeline")?;
    m.add_function(wrap_pyfunction!(convert, &m)?)?;
    m.add_function(wrap_pyfunction!(convert_bytes, &m)?)?;
    m.add_function(wrap_pyfunction!(format_as, &m)?)?;
    parent.add_submodule(&m)?;
    py.import("sys")?
        .getattr("modules")?
        .set_item(format!("{}.pipeline", parent.name()?), &m)?;
    Ok(())
}
