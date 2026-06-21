use cryptopal_core::error::CryptopalError as CoreError;
use pyo3::create_exception;
use pyo3::exceptions::PyException;
use pyo3::prelude::*;

create_exception!(_cryptopal, CryptopalError, PyException);

pub fn into_pyerr(err: CoreError) -> PyErr {
    CryptopalError::new_err(err.to_string())
}

pub fn parse_str<T: std::str::FromStr<Err = CoreError>>(s: &str) -> PyResult<T> {
    s.parse().map_err(into_pyerr)
}
