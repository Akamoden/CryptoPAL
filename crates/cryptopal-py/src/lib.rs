mod analyze;
mod asymmetric;
mod classic;
mod encoding;
mod error;
mod grep;
mod hash;
mod kdf;
mod mac;
mod oracle;
mod padding;
mod pipeline;
mod sign;
mod symmetric;
mod util;

use pyo3::prelude::*;
use pyo3::types::PyModule;

use error::CryptopalError;

#[pymodule]
fn _cryptopal(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("CryptopalError", m.py().get_type::<CryptopalError>())?;
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    hash::register(m)?;
    encoding::register(m)?;
    padding::register(m)?;
    symmetric::register(m)?;
    asymmetric::register(m)?;
    sign::register(m)?;
    kdf::register(m)?;
    mac::register(m)?;
    classic::register(m)?;
    analyze::register(m)?;
    grep::register(m)?;
    pipeline::register(m)?;
    oracle::register(m)?;
    Ok(())
}
