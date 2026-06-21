use crate::error::CryptopalError;
use crate::types::ByteBuf;

pub mod der;
pub mod pem;

const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Wire representation for byte payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireFormat {
    Hex,
    Base64,
    Raw,
}

impl std::str::FromStr for WireFormat {
    type Err = CryptopalError;

    fn from_str(fmt: &str) -> Result<Self, Self::Err> {
        match fmt {
            "hex" => Ok(Self::Hex),
            "b64" => Ok(Self::Base64),
            "raw" => Ok(Self::Raw),
            _ => Err(CryptopalError::InvalidFormat {
                message: format!("unknown format '{fmt}' — use hex, b64, or raw"),
            }),
        }
    }
}

/// Decodes bytes from the given wire format.
pub fn decode(data: &[u8], format: WireFormat) -> Result<ByteBuf, CryptopalError> {
    match format {
        WireFormat::Hex => hex_decode(data).map(ByteBuf::from),
        WireFormat::Base64 => b64_decode(data).map(ByteBuf::from),
        WireFormat::Raw => Ok(ByteBuf::from_slice(data)),
    }
}

/// Encodes bytes to the given wire format. Raw returns lossy ASCII.
pub fn encode(data: &[u8], format: WireFormat) -> String {
    match format {
        WireFormat::Hex => hex_encode(data),
        WireFormat::Base64 => b64_encode(data),
        WireFormat::Raw => String::from_utf8_lossy(data).into_owned(),
    }
}

/// Decodes using a format name string (CLI boundary).
pub fn decode_format(data: &[u8], fmt: &str) -> Result<ByteBuf, CryptopalError> {
    decode(data, fmt.parse()?)
}

/// Formats output using a format name string (CLI boundary).
pub fn format_output(data: &[u8], fmt: &str) -> String {
    match fmt {
        "b64" => b64_encode(data),
        "ascii" => String::from_utf8_lossy(data).into_owned(),
        _ => hex_encode(data),
    }
}

/// Decodes hex bytes (whitespace ignored).
pub fn hex_decode(data: &[u8]) -> Result<Vec<u8>, CryptopalError> {
    let s: Vec<u8> = data
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if !s.len().is_multiple_of(2) {
        return Err(CryptopalError::InvalidHex {
            message: "odd-length hex string".to_owned(),
        });
    }
    s.chunks(2)
        .map(|p| Ok((nibble(p[0])? << 4) | nibble(p[1])?))
        .collect()
}

/// Encodes bytes as lowercase hex without separators.
pub fn hex_encode(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

/// Standard base64 encode.
pub fn b64_encode(data: &[u8]) -> String {
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0] as u32,
            chunk.get(1).copied().unwrap_or(0) as u32,
            chunk.get(2).copied().unwrap_or(0) as u32,
        ];
        let n = (b[0] << 16) | (b[1] << 8) | b[2];
        out.push(B64[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64[((n >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            B64[((n >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64[(n & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// Standard base64 decode.
pub fn b64_decode(data: &[u8]) -> Result<Vec<u8>, CryptopalError> {
    let s: Vec<u8> = data
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace() && *b != b'=')
        .collect();
    let vals: Result<Vec<u8>, CryptopalError> = s.iter().copied().map(b64_val).collect();
    let vals = vals?;
    let mut out = Vec::new();
    for chunk in vals.chunks(4) {
        let v = [
            chunk[0] as u32,
            chunk.get(1).copied().unwrap_or(0) as u32,
            chunk.get(2).copied().unwrap_or(0) as u32,
            chunk.get(3).copied().unwrap_or(0) as u32,
        ];
        let n = (v[0] << 18) | (v[1] << 12) | (v[2] << 6) | v[3];
        out.push(((n >> 16) & 0xff) as u8);
        if chunk.len() > 2 {
            out.push(((n >> 8) & 0xff) as u8);
        }
        if chunk.len() > 3 {
            out.push((n & 0xff) as u8);
        }
    }
    Ok(out)
}

fn nibble(b: u8) -> Result<u8, CryptopalError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(CryptopalError::InvalidHex {
            message: format!("invalid hex char: {:?}", b as char),
        }),
    }
}

fn b64_val(b: u8) -> Result<u8, CryptopalError> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(CryptopalError::InvalidBase64 {
            message: format!("invalid base64 char: {:?}", b as char),
        }),
    }
}
