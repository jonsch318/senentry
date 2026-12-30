//! Assuan line encoding/decoding and GnuPG mnemonic helpers.

/// Maximum Assuan protocol line length (bytes) per the libassuan specification.
pub const MAX_ASSUAN_LINE: usize = 1000;

/// Strips GTK/GnuPG underscore mnemonics (e.g., `_OK` -> `OK`, `Foo__Bar` -> `Foo_Bar`).
pub fn strip_mnemonic(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '_' {
            if chars.peek() == Some(&'_') {
                out.push('_');
                chars.next();
            }
            // Otherwise skip single accelerator underscore
        } else {
            out.push(c);
        }
    }
    out
}

/// Percent-decodes an Assuan command argument (`%XX` -> byte).
///
/// Embedded NUL bytes (`%00`) are stripped for safety.
pub fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            let decoded = (hi << 4) | lo;
            // Reject embedded NUL bytes for safety.
            if decoded != 0 {
                out.push(decoded);
            }
            i += 3;
            continue;
        }
        if bytes[i] != 0 {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Percent-encodes a valid UTF-8 string for Assuan `D <data>` lines, preserving
/// multibyte UTF-8 characters as required by GnuPG.
pub fn percent_encode_str(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    for ch in input.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '\r' => out.push_str("%0D"),
            '\n' => out.push_str("%0A"),
            '\0' => out.push_str("%00"),
            _ => out.push(ch),
        }
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_decode_and_encode_roundtrip() {
        assert_eq!(percent_decode("Line1%0ALine2%25ok"), "Line1\nLine2%ok");
        assert_eq!(percent_encode_str("p@ss%1\n2\r3"), "p@ss%251%0A2%0D3");
        assert_eq!(percent_encode_str("üñîçødé"), "üñîçødé");
    }

    #[test]
    fn strip_mnemonic_handles_single_and_escaped_underscores() {
        assert_eq!(strip_mnemonic("_OK"), "OK");
        assert_eq!(strip_mnemonic("_Cancel"), "Cancel");
        assert_eq!(strip_mnemonic("Foo__Bar"), "Foo_Bar");
    }
}
