use cryptopal_core::sign::{
    ecdsa_p256_generate, ecdsa_p256_sign, ecdsa_p256_verify, ed25519_generate, ed25519_sign,
    ed25519_verify, EcdsaP256PrivateKey, EcdsaP256PublicKey, EcdsaP256Signature, Ed25519PrivateKey,
    Ed25519PublicKey, Ed25519Signature,
};
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyModule};

use crate::error::into_pyerr;
use crate::util::{bytes_from_py, bytes_to_py, fixed_bytes};

#[pyfunction]
fn ed25519_gen(py: Python<'_>) -> PyResult<Py<PyAny>> {
    let kp = ed25519_generate().map_err(into_pyerr)?;
    let d = PyDict::new(py);
    d.set_item("seed", kp.private.as_bytes().to_vec())?;
    d.set_item("public", kp.public.as_bytes().to_vec())?;
    Ok(d.into())
}

#[pyfunction]
fn ed25519_sign_msg(py: Python<'_>, seed: &Bound<'_, PyAny>, message: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let seed = Ed25519PrivateKey::from_bytes(fixed_bytes::<32>(
        &bytes_from_py(seed)?,
        "Ed25519 seed",
    )?);
    let sig = ed25519_sign(&seed, &bytes_from_py(message)?);
    bytes_to_py(py, sig.as_bytes())
}

#[pyfunction]
fn ed25519_verify_msg(
    public: &Bound<'_, PyAny>,
    message: &Bound<'_, PyAny>,
    signature: &Bound<'_, PyAny>,
) -> PyResult<()> {
    let public = Ed25519PublicKey(fixed_bytes::<32>(
        &bytes_from_py(public)?,
        "Ed25519 public key",
    )?);
    let sig_bytes = bytes_from_py(signature)?;
    if sig_bytes.len() != 64 {
        return Err(pyo3::exceptions::PyValueError::new_err(
            "Ed25519 signature must be 64 bytes",
        ));
    }
    let mut arr = [0u8; 64];
    arr.copy_from_slice(&sig_bytes);
    ed25519_verify(
        &public,
        &bytes_from_py(message)?,
        &Ed25519Signature(arr),
    )
    .map_err(into_pyerr)
}

#[pyfunction]
fn ecdsa_p256_gen(py: Python<'_>) -> PyResult<Py<PyAny>> {
    let kp = ecdsa_p256_generate().map_err(into_pyerr)?;
    let d = PyDict::new(py);
    d.set_item("private", kp.private.0.to_vec())?;
    d.set_item("public", kp.public.0.to_vec())?;
    Ok(d.into())
}

#[pyfunction]
fn ecdsa_p256_sign_msg(
    private: &Bound<'_, PyAny>,
    message: &Bound<'_, PyAny>,
) -> PyResult<Vec<u8>> {
    let private = EcdsaP256PrivateKey(fixed_bytes::<32>(
        &bytes_from_py(private)?,
        "P-256 private key",
    )?);
    Ok(ecdsa_p256_sign(&private, &bytes_from_py(message)?)
        .map_err(into_pyerr)?
        .0)
}

#[pyfunction]
fn ecdsa_p256_verify_msg(
    public: &Bound<'_, PyAny>,
    message: &Bound<'_, PyAny>,
    signature: &Bound<'_, PyAny>,
) -> PyResult<()> {
    ecdsa_p256_verify(
        &EcdsaP256PublicKey(bytes_from_py(public)?),
        &bytes_from_py(message)?,
        &EcdsaP256Signature(bytes_from_py(signature)?),
    )
    .map_err(into_pyerr)
}

pub fn register(parent: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = parent.py();
    let m = PyModule::new(py, "sign")?;
    m.add_function(wrap_pyfunction!(ed25519_gen, &m)?)?;
    m.add_function(wrap_pyfunction!(ed25519_sign_msg, &m)?)?;
    m.add_function(wrap_pyfunction!(ed25519_verify_msg, &m)?)?;
    m.add_function(wrap_pyfunction!(ecdsa_p256_gen, &m)?)?;
    m.add_function(wrap_pyfunction!(ecdsa_p256_sign_msg, &m)?)?;
    m.add_function(wrap_pyfunction!(ecdsa_p256_verify_msg, &m)?)?;
    parent.add_submodule(&m)?;
    py.import("sys")?
        .getattr("modules")?
        .set_item(format!("{}.sign", parent.name()?), &m)?;
    Ok(())
}
