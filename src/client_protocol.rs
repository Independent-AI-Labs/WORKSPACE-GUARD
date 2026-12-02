//! Shared wire helpers for the capless broker clients.
//!
//! The hook client (`WSGH1`) and the exec client (`WSGE1`) speak different
//! request shapes but the same framing: percent-encoded line headers, a
//! length-prefixed body, and no dependence on EOF. One owner for that framing,
//! so a fix to the escaping or the header bound lands in both clients at once.
//!
//! Included by each client binary with `#[path]`; there is no library crate in
//! this package, and the clients must stay free of any dependency the guard
//! does not already allow.

use std::io::Read;

/// Maximum length of one header line or one encoded field.
pub const MAX_TEXT: usize = 4096;

/// REQ-GGUARD-091-style percent encoding for the client wire: every byte
/// outside printable ASCII, plus `%`, newline and `=` (the field separators),
/// becomes an uppercase two-digit hex escape. Byte-exact and reversible.
pub fn pct(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        if (0x21..=0x7e).contains(&b) && b != b'%' && b != b'\n' && b != b'=' {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

/// Strip exactly `prefix`, or report what arrived instead. A near-miss is an
/// error, never an accepted match.
pub fn field(line: &str, prefix: &str) -> Result<String, String> {
    line.strip_prefix(prefix)
        .map(str::to_owned)
        .ok_or_else(|| format!("expected {prefix:?}, got {line:?}"))
}

/// Read one newline-terminated header line. An unterminated or overlong line
/// is an error: neither end depends on EOF, so a closed channel mid-header is
/// distinguishable from a complete request.
pub fn read_line<R: Read>(r: &mut R) -> Result<String, String> {
    let mut out = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = r.read(&mut byte).map_err(|e| format!("header read: {e}"))?;
        if n == 0 {
            return Err("channel closed mid-header".into());
        }
        if byte[0] == b'\n' {
            return String::from_utf8(out).map_err(|_| "non-UTF-8 header".to_string());
        }
        if out.len() >= MAX_TEXT {
            return Err("header line exceeds the protocol limit".into());
        }
        out.push(byte[0]);
    }
}

#[cfg(test)]
mod tests {
    use super::{field, pct, read_line};
    use std::io;

    #[test]
    fn pct_escapes_separators_and_newlines() {
        assert_eq!(pct(b"a=b"), "a%3Db");
        assert_eq!(pct(b"a\nb"), "a%0Ab");
        assert_eq!(pct(b"a%b"), "a%25b");
        assert_eq!(pct(b"plain"), "plain");
    }

    #[test]
    fn pct_passes_printable_path_bytes_through() {
        assert_eq!(pct(b"/usr/lib/git-core/git"), "/usr/lib/git-core/git");
    }

    #[test]
    fn field_strips_only_the_exact_prefix() {
        assert_eq!(field("EXIT 3", "EXIT ").expect("field"), "3");
        assert!(field("OUTLEN 3", "EXIT ").is_err());
    }

    #[test]
    fn read_line_stops_at_newline_and_keeps_the_rest() {
        let mut cur = io::Cursor::new(b"first\nsecond\n".to_vec());
        assert_eq!(read_line(&mut cur).expect("line"), "first");
        assert_eq!(read_line(&mut cur).expect("line"), "second");
        assert!(read_line(&mut cur).is_err());
    }

    #[test]
    fn read_line_rejects_an_unterminated_header() {
        let mut cur = io::Cursor::new(b"no-newline".to_vec());
        assert!(read_line(&mut cur).is_err());
    }

    #[test]
    fn read_line_rejects_an_overlong_header() {
        let mut cur = io::Cursor::new(vec![b'x'; super::MAX_TEXT + 1]);
        assert!(read_line(&mut cur).is_err());
    }
}
