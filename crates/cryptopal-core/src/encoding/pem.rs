//! Minimal PEM wrapping for DER blobs.

use crate::encoding;
use crate::error::CryptopalError;

/// Wraps DER bytes in a PEM block with the given label.
pub fn pem_encode(label: &str, der: &[u8]) -> String {
    let b64 = encoding::b64_encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("base64 ascii"));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

/// Parses a PEM block, returning `(label, der_bytes)`.
pub fn pem_decode(pem: &str) -> Result<(String, Vec<u8>), CryptopalError> {
    let lines: Vec<&str> = pem
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.len() < 3 {
        return Err(CryptopalError::InvalidFormat {
            message: "invalid PEM structure".to_owned(),
        });
    }
    let begin = lines[0]
        .strip_prefix("-----BEGIN ")
        .and_then(|s| s.strip_suffix("-----"))
        .ok_or(CryptopalError::InvalidFormat {
            message: "missing BEGIN header".to_owned(),
        })?;
    let end = lines
        .last()
        .and_then(|l| l.strip_prefix("-----END "))
        .and_then(|s| s.strip_suffix("-----"))
        .ok_or(CryptopalError::InvalidFormat {
            message: "missing END footer".to_owned(),
        })?;
    if begin != end {
        return Err(CryptopalError::InvalidFormat {
            message: "PEM label mismatch".to_owned(),
        });
    }
    let body: String = lines[1..lines.len() - 1].concat();
    let der = encoding::b64_decode(body.as_bytes())?;
    Ok((begin.to_owned(), der))
}
