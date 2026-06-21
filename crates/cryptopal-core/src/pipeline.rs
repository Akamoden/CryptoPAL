use crate::classic::xor_apply;
use crate::encoding;
use crate::error::CryptopalError;

/// One step in a transform pipeline, parsed from a DSL token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PipelineStep {
    Hex,
    B64,
    Raw,
    XorHex(String),
    XorString(String),
    PrintHex,
    PrintB64,
    PrintAscii,
}

/// Parses a single pipeline step token.
pub fn parse_pipeline(step: &str) -> Result<Vec<PipelineStep>, CryptopalError> {
    Ok(vec![parse_one(step)?])
}

fn parse_one(step: &str) -> Result<PipelineStep, CryptopalError> {
    match step {
        "hex" => Ok(PipelineStep::Hex),
        "b64" => Ok(PipelineStep::B64),
        "raw" => Ok(PipelineStep::Raw),
        ">hex" => Ok(PipelineStep::PrintHex),
        ">b64" => Ok(PipelineStep::PrintB64),
        ">ascii" => Ok(PipelineStep::PrintAscii),
        s if s.starts_with("xor:") => Ok(PipelineStep::XorHex(s[4..].to_owned())),
        s if s.starts_with("xors:") => {
            let key = &s[5..];
            if key.is_empty() {
                Err(CryptopalError::InvalidKey {
                    algorithm: crate::types::KeyAlgorithm::XorRepeating,
                    expected_len: 1,
                    actual_len: 0,
                })
            } else {
                Ok(PipelineStep::XorString(key.to_owned()))
            }
        }
        _ => Err(CryptopalError::Pipeline {
            step: step.to_owned(),
            message: "unknown step — use hex, b64, xor:XX, xors:ICE, >hex, >b64, >ascii".to_owned(),
        }),
    }
}

/// Applies parsed pipeline steps to `data` (non-interactive steps only).
pub fn run_pipeline(data: &[u8], steps: &[PipelineStep]) -> Result<Vec<u8>, CryptopalError> {
    let mut buf = data.to_vec();
    for step in steps {
        buf = apply_step(step, buf)?;
    }
    Ok(buf)
}

fn apply_step(step: &PipelineStep, buf: Vec<u8>) -> Result<Vec<u8>, CryptopalError> {
    match step {
        PipelineStep::Hex => encoding::hex_decode(&buf),
        PipelineStep::B64 => encoding::b64_decode(&buf),
        PipelineStep::Raw => Ok(buf),
        PipelineStep::XorHex(key_str) => {
            let key = encoding::hex_decode(key_str.trim().trim_start_matches("0x").as_bytes())
                .map_err(|_| CryptopalError::Pipeline {
                    step: format!("xor:{key_str}"),
                    message: "invalid xor key".to_owned(),
                })?;
            Ok(xor_apply(&buf, &key).into_vec())
        }
        PipelineStep::XorString(key_str) => Ok(xor_apply(&buf, key_str.as_bytes()).into_vec()),
        PipelineStep::PrintHex | PipelineStep::PrintB64 | PipelineStep::PrintAscii => Ok(buf),
    }
}

/// Returns formatted output for print steps.
pub fn format_print_step(step: &PipelineStep, data: &[u8]) -> Option<String> {
    match step {
        PipelineStep::PrintHex => Some(format!("[>hex]   {}", encoding::hex_encode(data))),
        PipelineStep::PrintB64 => Some(format!("[>b64]   {}", encoding::b64_encode(data))),
        PipelineStep::PrintAscii => Some(format!("[>ascii] {}", String::from_utf8_lossy(data))),
        _ => None,
    }
}

/// Preview line after a transform step.
pub fn step_preview(step_name: &str, data: &[u8]) -> String {
    let preview = encoding::hex_encode(&data[..data.len().min(256)]);
    let ellipsis = if data.len() > 256 {
        "  ...(use 'hex' for full dump)"
    } else {
        ""
    };
    format!(
        "  [{step_name}] {} bytes: {preview}{ellipsis}",
        data.len()
    )
}
