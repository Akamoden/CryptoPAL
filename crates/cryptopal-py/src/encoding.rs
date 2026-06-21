use cryptopal_core::asymmetric::{RsaPrivateKey, RsaPublicKey, X25519PrivateKey, X25519PublicKey};
use cryptopal_core::encoding;
use cryptopal_core::encoding::der::{
    ecdh_p256_public_key_to_spki_der, ed25519_private_key_to_pkcs8_der,
    ed25519_public_key_to_spki_der, private_key_from_pkcs8_der, public_key_from_spki_der,
    rsa_private_key_to_pkcs8_der, rsa_public_key_to_spki_der, x25519_private_key_to_pkcs8_der,
    x25519_public_key_to_spki_der, Pkcs8PrivateKey, SpkiPublicKey,
};
use cryptopal_core::encoding::pem::{pem_decode, pem_encode};
use cryptopal_core::encoding::WireFormat;
use cryptopal_core::sign::{Ed25519PrivateKey, Ed25519PublicKey};
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyModule};

use crate::error::into_pyerr;
use crate::util::{biguint_to_hex, bytes_from_py, bytes_to_py, parse_biguint_hex};

#[pyfunction]
fn hex_encode(data: &Bound<'_, PyAny>) -> PyResult<String> {
    Ok(encoding::hex_encode(&bytes_from_py(data)?))
}

#[pyfunction]
fn hex_decode(s: &str) -> PyResult<Vec<u8>> {
    encoding::hex_decode(s.as_bytes()).map_err(into_pyerr)
}

#[pyfunction]
fn b64_encode(data: &Bound<'_, PyAny>) -> PyResult<String> {
    Ok(encoding::b64_encode(&bytes_from_py(data)?))
}

#[pyfunction]
fn b64_decode(s: &str) -> PyResult<Vec<u8>> {
    encoding::b64_decode(s.as_bytes()).map_err(into_pyerr)
}

#[pyfunction]
#[pyo3(signature = (data, format))]
fn encode(data: &Bound<'_, PyAny>, format: &str) -> PyResult<String> {
    let fmt: WireFormat = format.parse().map_err(into_pyerr)?;
    Ok(encoding::encode(&bytes_from_py(data)?, fmt))
}

#[pyfunction]
#[pyo3(signature = (data, format))]
fn decode(py: Python<'_>, data: &Bound<'_, PyAny>, format: &str) -> PyResult<Py<PyAny>> {
    let fmt: WireFormat = format.parse().map_err(into_pyerr)?;
    let bytes = bytes_from_py(data)?;
    let out = encoding::decode(&bytes, fmt).map_err(into_pyerr)?;
    bytes_to_py(py, out.as_bytes())
}

#[pyfunction]
fn pem_wrap(label: &str, der: &Bound<'_, PyAny>) -> PyResult<String> {
    Ok(pem_encode(label, &bytes_from_py(der)?))
}

#[pyfunction]
fn pem_unwrap(pem: &str) -> PyResult<(String, Vec<u8>)> {
    pem_decode(pem).map_err(into_pyerr)
}

fn spki_to_dict(py: Python<'_>, key: SpkiPublicKey) -> PyResult<Py<PyAny>> {
    let d = PyDict::new(py);
    match key {
        SpkiPublicKey::Rsa(k) => {
            d.set_item("type", "rsa")?;
            d.set_item("n", biguint_to_hex(&k.n))?;
            d.set_item("e", biguint_to_hex(&k.e))?;
        }
        SpkiPublicKey::Ed25519(k) => {
            d.set_item("type", "ed25519")?;
            d.set_item("public", k.as_bytes().to_vec())?;
        }
        SpkiPublicKey::X25519(k) => {
            d.set_item("type", "x25519")?;
            d.set_item("public", k.as_bytes().to_vec())?;
        }
        SpkiPublicKey::EcP256(k) => {
            d.set_item("type", "ecdh-p256")?;
            d.set_item("public", k.as_bytes().to_vec())?;
        }
    }
    Ok(d.into())
}

fn pkcs8_to_dict(py: Python<'_>, key: Pkcs8PrivateKey) -> PyResult<Py<PyAny>> {
    let d = PyDict::new(py);
    match key {
        Pkcs8PrivateKey::Rsa(m) => {
            d.set_item("type", "rsa")?;
            d.set_item("n", biguint_to_hex(&m.key.n))?;
            d.set_item("e", biguint_to_hex(&m.key.e))?;
            d.set_item("d", biguint_to_hex(&m.key.d))?;
            d.set_item("p", biguint_to_hex(&m.p))?;
            d.set_item("q", biguint_to_hex(&m.q))?;
        }
        Pkcs8PrivateKey::Ed25519(k) => {
            d.set_item("type", "ed25519")?;
            d.set_item("seed", k.as_bytes().to_vec())?;
        }
        Pkcs8PrivateKey::X25519(k) => {
            d.set_item("type", "x25519")?;
            d.set_item("private", k.as_bytes().to_vec())?;
        }
    }
    Ok(d.into())
}

#[pyfunction]
fn spki_parse(py: Python<'_>, der: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    spki_to_dict(
        py,
        public_key_from_spki_der(&bytes_from_py(der)?).map_err(into_pyerr)?,
    )
}

#[pyfunction]
fn pkcs8_parse(py: Python<'_>, der: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    pkcs8_to_dict(
        py,
        private_key_from_pkcs8_der(&bytes_from_py(der)?).map_err(into_pyerr)?,
    )
}

#[pyfunction]
#[pyo3(signature = (n, e))]
fn rsa_spki_wrap(n: &str, e: &str) -> PyResult<Vec<u8>> {
    let key = RsaPublicKey {
        n: parse_biguint_hex(n)?,
        e: parse_biguint_hex(e)?,
    };
    rsa_public_key_to_spki_der(&key).map_err(into_pyerr)
}

#[pyfunction]
fn ed25519_spki_wrap(public: &Bound<'_, PyAny>) -> PyResult<Vec<u8>> {
    let bytes = bytes_from_py(public)?;
    if bytes.len() != 32 {
        return Err(pyo3::exceptions::PyValueError::new_err(
            "Ed25519 public key must be 32 bytes",
        ));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(ed25519_public_key_to_spki_der(&Ed25519PublicKey(arr)))
}

#[pyfunction]
fn x25519_spki_wrap(public: &Bound<'_, PyAny>) -> PyResult<Vec<u8>> {
    let bytes = bytes_from_py(public)?;
    if bytes.len() != 32 {
        return Err(pyo3::exceptions::PyValueError::new_err(
            "X25519 public key must be 32 bytes",
        ));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(x25519_public_key_to_spki_der(&X25519PublicKey(arr)))
}

#[pyfunction]
fn ecdh_p256_spki_wrap(public: &Bound<'_, PyAny>) -> PyResult<Vec<u8>> {
    Ok(ecdh_p256_public_key_to_spki_der(
        &cryptopal_core::asymmetric::EcdhP256PublicKey(bytes_from_py(public)?),
    ))
}

#[pyfunction]
#[pyo3(signature = (n, e, d, p, q))]
fn rsa_pkcs8_wrap(n: &str, e: &str, d: &str, p: &str, q: &str) -> PyResult<Vec<u8>> {
    let key = RsaPrivateKey {
        n: parse_biguint_hex(n)?,
        e: parse_biguint_hex(e)?,
        d: parse_biguint_hex(d)?,
    };
    rsa_private_key_to_pkcs8_der(&key, &parse_biguint_hex(p)?, &parse_biguint_hex(q)?)
        .map_err(into_pyerr)
}

#[pyfunction]
fn ed25519_pkcs8_wrap(seed: &Bound<'_, PyAny>) -> PyResult<Vec<u8>> {
    let bytes = bytes_from_py(seed)?;
    if bytes.len() != 32 {
        return Err(pyo3::exceptions::PyValueError::new_err(
            "Ed25519 seed must be 32 bytes",
        ));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(ed25519_private_key_to_pkcs8_der(&Ed25519PrivateKey::from_bytes(arr)))
}

#[pyfunction]
fn x25519_pkcs8_wrap(private: &Bound<'_, PyAny>) -> PyResult<Vec<u8>> {
    let bytes = bytes_from_py(private)?;
    if bytes.len() != 32 {
        return Err(pyo3::exceptions::PyValueError::new_err(
            "X25519 private key must be 32 bytes",
        ));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(x25519_private_key_to_pkcs8_der(&X25519PrivateKey::from_bytes(arr)))
}

pub fn register(parent: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = parent.py();
    let m = PyModule::new(py, "encoding")?;
    m.add_function(wrap_pyfunction!(hex_encode, &m)?)?;
    m.add_function(wrap_pyfunction!(hex_decode, &m)?)?;
    m.add_function(wrap_pyfunction!(b64_encode, &m)?)?;
    m.add_function(wrap_pyfunction!(b64_decode, &m)?)?;
    m.add_function(wrap_pyfunction!(encode, &m)?)?;
    m.add_function(wrap_pyfunction!(decode, &m)?)?;
    m.add_function(wrap_pyfunction!(pem_wrap, &m)?)?;
    m.add_function(wrap_pyfunction!(pem_unwrap, &m)?)?;
    m.add_function(wrap_pyfunction!(spki_parse, &m)?)?;
    m.add_function(wrap_pyfunction!(pkcs8_parse, &m)?)?;
    m.add_function(wrap_pyfunction!(rsa_spki_wrap, &m)?)?;
    m.add_function(wrap_pyfunction!(ed25519_spki_wrap, &m)?)?;
    m.add_function(wrap_pyfunction!(x25519_spki_wrap, &m)?)?;
    m.add_function(wrap_pyfunction!(ecdh_p256_spki_wrap, &m)?)?;
    m.add_function(wrap_pyfunction!(rsa_pkcs8_wrap, &m)?)?;
    m.add_function(wrap_pyfunction!(ed25519_pkcs8_wrap, &m)?)?;
    m.add_function(wrap_pyfunction!(x25519_pkcs8_wrap, &m)?)?;
    parent.add_submodule(&m)?;
    py.import("sys")?
        .getattr("modules")?
        .set_item(format!("{}.encoding", parent.name()?), &m)?;
    Ok(())
}
