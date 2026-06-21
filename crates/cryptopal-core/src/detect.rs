/// Detected file category from magic-byte inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileType {
    Elf,
    Pe,
    Png,
    Jpeg,
    Gif,
    Pdf,
    Zip,
    Gzip,
    Text,
    Unknown,
}

impl FileType {
    /// Human-readable label for display.
    pub fn label(self) -> &'static str {
        match self {
            Self::Elf => "ELF Binary",
            Self::Pe => "PE/Windows Executable",
            Self::Png => "PNG Image",
            Self::Jpeg => "JPEG Image",
            Self::Gif => "GIF Image",
            Self::Pdf => "PDF Document",
            Self::Zip => "ZIP Archive",
            Self::Gzip => "Gzip Archive",
            Self::Text => "Text / Source",
            Self::Unknown => "Unknown / Raw Binary",
        }
    }
}

/// Identifies likely file type from leading bytes and printable ratio.
pub fn detect(data: &[u8]) -> FileType {
    match data {
        [0x7f, b'E', b'L', b'F', ..] => FileType::Elf,
        [b'M', b'Z', ..] => FileType::Pe,
        [0x89, b'P', b'N', b'G', ..] => FileType::Png,
        [0xFF, 0xD8, 0xFF, ..] => FileType::Jpeg,
        [b'G', b'I', b'F', b'8', ..] => FileType::Gif,
        [b'%', b'P', b'D', b'F', ..] => FileType::Pdf,
        [b'P', b'K', 0x03, 0x04, ..] => FileType::Zip,
        [0x1f, 0x8b, ..] => FileType::Gzip,
        _ if is_text(data) => FileType::Text,
        _ => FileType::Unknown,
    }
}

fn is_text(data: &[u8]) -> bool {
    let sample = &data[..data.len().min(512)];
    let non_printable = sample
        .iter()
        .filter(|&&b| !(b == b'\t' || b == b'\n' || b == b'\r' || (0x20..0x7f).contains(&b)))
        .count();
    non_printable * 10 < sample.len()
}
