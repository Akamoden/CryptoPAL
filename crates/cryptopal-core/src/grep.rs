use regex::Regex;

/// Hardcoded forensic patterns — compiled once at first use.
static ENCODING_PATTERNS: &[(&str, &str)] = &[
    (r"[A-Za-z0-9+/]{20,}={0,2}", "base64 blobs"),
    (r"[0-9a-fA-F]{16,}", "hex blobs"),
    (r"\b[0-9a-fA-F]{32}\b", "MD5-like hashes"),
    (r"\b[0-9a-fA-F]{40}\b", "SHA1-like hashes"),
    (r"\b[0-9a-fA-F]{64}\b", "SHA256-like hashes"),
    (r"https?://\S{8,}", "URLs"),
    (r"\b\d{1,3}(?:\.\d{1,3}){3}\b", "IP addresses"),
    (r"\$2[aby]\$\d{2}\$\S{53}", "bcrypt hashes"),
];

/// Scans text for common encoded or notable patterns.
pub fn detect_encodings(data: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(data);
    ENCODING_PATTERNS
        .iter()
        .filter_map(|(pat, label)| {
            // Patterns are static literals; failure would be a programmer error.
            let re = match Regex::new(pat) {
                Ok(r) => r,
                Err(_) => return None,
            };
            let count = re.find_iter(&text).count();
            (count > 0).then_some(format!("  {label}: {count}"))
        })
        .collect()
}

/// Regex search over lossy UTF-8 view of `data`.
pub fn regex_search(data: &[u8], pattern: &str) -> Result<Vec<String>, regex::Error> {
    let re = Regex::new(pattern)?;
    let text = String::from_utf8_lossy(data);
    Ok(re.find_iter(&text).map(|m| m.as_str().to_owned()).collect())
}
