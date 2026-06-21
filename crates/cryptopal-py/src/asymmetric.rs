use cryptopal_core::asymmetric::{
    dh_public, dh_shared, ecdh_p256_generate, ecdh_p256_shared, rsa_decrypt as core_rsa_decrypt,
    rsa_encrypt as core_rsa_encrypt, rsa_from_primes, rsa_generate,
    rsa_oaep_decrypt as core_rsa_oaep_decrypt, rsa_oaep_encrypt as core_rsa_oaep_encrypt,
    rsa_pss_sign as core_rsa_pss_sign, rsa_pss_verify as core_rsa_pss_verify, x25519_generate,
    x25519_shared, DhParams, EcdhP256PrivateKey, EcdhP256PublicKey, RsaPrivateKey, RsaPublicKey,
    X25519PrivateKey, X25519PublicKey,
};
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyModule};

use crate::error::into_pyerr;
use crate::util::{biguint_to_hex, bytes_from_py, bytes_to_py, fixed_bytes, parse_biguint_hex};

fn rsa_public(n: &str, e: &str) -> PyResult<RsaPublicKey> {
    Ok(RsaPublicKey {
        n: parse_biguint_hex(n)?,
        e: parse_biguint_hex(e)?,
    })
}

fn rsa_private(n: &str, e: &str, d: &str) -> PyResult<RsaPrivateKey> {
    Ok(RsaPrivateKey {
        n: parse_biguint_hex(n)?,
        e: parse_biguint_hex(e)?,
        d: parse_biguint_hex(d)?,
    })
}

#[pyfunction]
#[pyo3(signature = (n, e, plaintext))]
fn rsa_encrypt_raw(py: Python<'_>, n: &str, e: &str, plaintext: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let out = core_rsa_encrypt(&rsa_public(n, e)?, &bytes_from_py(plaintext)?).map_err(into_pyerr)?;
    bytes_to_py(py, out.as_bytes())
}

#[pyfunction]
#[pyo3(signature = (n, e, d, ciphertext))]
fn rsa_decrypt_raw(
    py: Python<'_>,
    n: &str,
    e: &str,
    d: &str,
    ciphertext: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let out = core_rsa_decrypt(&rsa_private(n, e, d)?, &bytes_from_py(ciphertext)?).map_err(into_pyerr)?;
    bytes_to_py(py, out.as_bytes())
}

#[pyfunction]
#[pyo3(signature = (n, e, plaintext))]
fn rsa_oaep_encrypt(py: Python<'_>, n: &str, e: &str, plaintext: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let out = core_rsa_oaep_encrypt(&rsa_public(n, e)?, &bytes_from_py(plaintext)?).map_err(into_pyerr)?;
    bytes_to_py(py, out.as_bytes())
}

#[pyfunction]
#[pyo3(signature = (n, e, d, ciphertext))]
fn rsa_oaep_decrypt(
    py: Python<'_>,
    n: &str,
    e: &str,
    d: &str,
    ciphertext: &Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let out =
        core_rsa_oaep_decrypt(&rsa_private(n, e, d)?, &bytes_from_py(ciphertext)?).map_err(into_pyerr)?;
    bytes_to_py(py, out.as_bytes())
}

#[pyfunction]
#[pyo3(signature = (n, e, d, message))]
fn rsa_pss_sign(py: Python<'_>, n: &str, e: &str, d: &str, message: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let out = core_rsa_pss_sign(&rsa_private(n, e, d)?, &bytes_from_py(message)?).map_err(into_pyerr)?;
    bytes_to_py(py, out.as_bytes())
}

#[pyfunction]
#[pyo3(signature = (n, e, message, signature))]
fn rsa_pss_verify(n: &str, e: &str, message: &Bound<'_, PyAny>, signature: &Bound<'_, PyAny>) -> PyResult<()> {
    core_rsa_pss_verify(
        &rsa_public(n, e)?,
        &bytes_from_py(message)?,
        &bytes_from_py(signature)?,
    )
    .map_err(into_pyerr)
}

#[pyfunction]
#[pyo3(signature = (bits=2048, e=65537))]
fn rsa_gen(py: Python<'_>, bits: u32, e: u64) -> PyResult<Py<PyAny>> {
    let generated = rsa_generate(bits, e).map_err(into_pyerr)?;
    let d = PyDict::new(py);
    d.set_item("n", biguint_to_hex(&generated.pair.public.n))?;
    d.set_item("e", biguint_to_hex(&generated.pair.public.e))?;
    d.set_item("d", biguint_to_hex(&generated.pair.private.d))?;
    d.set_item("p", biguint_to_hex(&generated.p))?;
    d.set_item("q", biguint_to_hex(&generated.q))?;
    Ok(d.into())
}

#[pyfunction]
#[pyo3(signature = (p, q, e=65537))]
fn rsa_from_pq(py: Python<'_>, p: &str, q: &str, e: u64) -> PyResult<Py<PyAny>> {
    let pair = rsa_from_primes(&parse_biguint_hex(p)?, &parse_biguint_hex(q)?, e)
        .map_err(into_pyerr)?;
    let d = PyDict::new(py);
    d.set_item("n", biguint_to_hex(&pair.public.n))?;
    d.set_item("e", biguint_to_hex(&pair.public.e))?;
    d.set_item("d", biguint_to_hex(&pair.private.d))?;
    Ok(d.into())
}

#[pyfunction]
fn dh_shared_secret(p: &str, g: &str, private: &str, peer_public: &str) -> PyResult<Vec<u8>> {
    let params = DhParams::from_hex(p, g).map_err(into_pyerr)?;
    let shared = dh_shared(
        &params,
        &parse_biguint_hex(private)?,
        &parse_biguint_hex(peer_public)?,
    );
    Ok(shared.to_bytes_be())
}

#[pyfunction]
fn dh_public_value(p: &str, g: &str, private: &str) -> PyResult<String> {
    let params = DhParams::from_hex(p, g).map_err(into_pyerr)?;
    Ok(biguint_to_hex(&dh_public(
        &params,
        &parse_biguint_hex(private)?,
    )))
}

#[pyfunction]
fn x25519_gen(py: Python<'_>) -> PyResult<Py<PyAny>> {
    let kp = x25519_generate().map_err(into_pyerr)?;
    let d = PyDict::new(py);
    d.set_item("private", kp.private.as_bytes().to_vec())?;
    d.set_item("public", kp.public.as_bytes().to_vec())?;
    Ok(d.into())
}

#[pyfunction]
fn x25519_shared_secret(private: &Bound<'_, PyAny>, peer_public: &Bound<'_, PyAny>) -> PyResult<Vec<u8>> {
    let private_key = X25519PrivateKey::from_bytes(fixed_bytes::<32>(
        &bytes_from_py(private)?,
        "X25519 private key",
    )?);
    let peer = X25519PublicKey(fixed_bytes::<32>(
        &bytes_from_py(peer_public)?,
        "X25519 public key",
    )?);
    Ok(x25519_shared(&private_key, &peer)
        .map_err(into_pyerr)?
        .to_vec())
}

#[pyfunction]
fn ecdh_p256_gen(py: Python<'_>) -> PyResult<Py<PyAny>> {
    let kp = ecdh_p256_generate().map_err(into_pyerr)?;
    let d = PyDict::new(py);
    d.set_item("private", kp.private.as_bytes().to_vec())?;
    d.set_item("public", kp.public.as_bytes().to_vec())?;
    Ok(d.into())
}

#[pyfunction]
fn ecdh_p256_shared_secret(
    private: &Bound<'_, PyAny>,
    peer_public: &Bound<'_, PyAny>,
) -> PyResult<Vec<u8>> {
    let private_key = EcdhP256PrivateKey(fixed_bytes::<32>(
        &bytes_from_py(private)?,
        "P-256 private key",
    )?);
    let peer = EcdhP256PublicKey(bytes_from_py(peer_public)?);
    Ok(ecdh_p256_shared(&private_key, &peer)
        .map_err(into_pyerr)?
        .to_vec())
}

pub fn register(parent: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = parent.py();
    let m = PyModule::new(py, "asymmetric")?;
    m.add_function(wrap_pyfunction!(rsa_encrypt_raw, &m)?)?;
    m.add_function(wrap_pyfunction!(rsa_decrypt_raw, &m)?)?;
    m.add_function(wrap_pyfunction!(rsa_oaep_encrypt, &m)?)?;
    m.add_function(wrap_pyfunction!(rsa_oaep_decrypt, &m)?)?;
    m.add_function(wrap_pyfunction!(rsa_pss_sign, &m)?)?;
    m.add_function(wrap_pyfunction!(rsa_pss_verify, &m)?)?;
    m.add_function(wrap_pyfunction!(rsa_gen, &m)?)?;
    m.add_function(wrap_pyfunction!(rsa_from_pq, &m)?)?;
    m.add_function(wrap_pyfunction!(dh_shared_secret, &m)?)?;
    m.add_function(wrap_pyfunction!(dh_public_value, &m)?)?;
    m.add_function(wrap_pyfunction!(x25519_gen, &m)?)?;
    m.add_function(wrap_pyfunction!(x25519_shared_secret, &m)?)?;
    m.add_function(wrap_pyfunction!(ecdh_p256_gen, &m)?)?;
    m.add_function(wrap_pyfunction!(ecdh_p256_shared_secret, &m)?)?;
    parent.add_submodule(&m)?;
    py.import("sys")?
        .getattr("modules")?
        .set_item(format!("{}.asymmetric", parent.name()?), &m)?;
    Ok(())
}
