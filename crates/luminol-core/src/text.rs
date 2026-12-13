//! Turns attacker-controlled bytes into text that is safe to store on one line.

use std::fmt::Write;

/// Longest DNS name in wire format (RFC 1035, section 2.3.4). Names and SNI values are cut to
/// this many bytes before escaping.
pub const MAX_NAME_BYTES: usize = 255;

/// Text taken from a packet. It is data, never instructions: it may have been written by an
/// attacker precisely so that whoever reads the log acts on it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Untrusted {
    /// Printable ASCII only; see [`escape`].
    pub text: String,
    /// The source was longer than the cap and `text` holds only its start.
    pub truncated: bool,
}

/// Escapes `bytes`, cut to `cap` bytes, as printable ASCII.
///
/// Bytes from space to tilde are kept, except the backslash. Every other byte, and the
/// backslash itself, becomes `\xNN` with two uppercase hexadecimal digits. Escaping the
/// backslash keeps the encoding unambiguous: a backslash in the output always starts an escape,
/// so the original bytes can be recovered and no input can forge an escape sequence. The output
/// never holds a line break or a control character, so one event stays one line.
#[must_use]
pub fn escape(bytes: &[u8], cap: usize) -> Untrusted {
    let kept = bytes.get(..cap).unwrap_or(bytes);
    let mut text = String::with_capacity(kept.len());
    for &byte in kept {
        push_escaped(&mut text, byte, &[]);
    }
    Untrusted {
        text,
        truncated: bytes.len() > cap,
    }
}

/// Appends one byte to `text` the way [`escape`] does, also escaping the bytes in `reserved`.
///
/// A caller that joins several values with a separator reserves the separator, so that it
/// cannot be confused with the same byte inside a value: a dot inside a DNS label, for example.
pub fn push_escaped(text: &mut String, byte: u8, reserved: &[u8]) {
    if matches!(byte, b' '..=b'~') && byte != b'\\' && !reserved.contains(&byte) {
        text.push(char::from(byte));
    } else {
        // Writing to a String cannot fail.
        let _ = write!(text, "\\x{byte:02X}");
    }
}

/// Inverse of [`escape`]: the bytes an escaped text stands for.
///
/// A backslash that does not start a well-formed `\xNN` is kept as it is, so text that did
/// not come from [`escape`] cannot make this fail.
#[must_use]
pub fn unescape(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut rest = text.as_bytes();
    while let Some((&byte, tail)) = rest.split_first() {
        if let [b'\\', b'x', high, low, after @ ..] = rest
            && let (Some(high), Some(low)) = (hex_digit(*high), hex_digit(*low))
        {
            out.push(high << 4 | low);
            rest = after;
        } else {
            out.push(byte);
            rest = tail;
        }
    }
    out
}

fn hex_digit(byte: u8) -> Option<u8> {
    char::from(byte)
        .to_digit(16)
        .and_then(|digit| u8::try_from(digit).ok())
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn keeps_printable_ascii_and_escapes_the_rest() {
        assert_eq!(escape(b"example.com", 255).text, "example.com");
        assert_eq!(escape(b"a\nb\tc\0", 255).text, "a\\x0Ab\\x09c\\x00");
        assert_eq!(escape("caf\u{e9}".as_bytes(), 255).text, "caf\\xC3\\xA9");
        assert_eq!(escape(&[0x7f, 0xff], 255).text, "\\x7F\\xFF");
    }

    #[test]
    fn escapes_the_backslash_so_that_input_cannot_forge_an_escape() {
        // The four input bytes `\x41` must not come out looking like an escaped "A".
        assert_eq!(escape(b"\\x41", 255).text, "\\x5Cx41");
        assert_eq!(unescape(&escape(b"\\x41", 255).text), b"\\x41");
    }

    #[test]
    fn escapes_reserved_bytes_on_request() {
        let mut text = String::new();
        for &byte in b"a.b" {
            push_escaped(&mut text, byte, b".");
        }
        assert_eq!(text, "a\\x2Eb");
    }

    #[test]
    fn cuts_at_the_cap_and_says_so() {
        let exact = escape(&[b'a'; 255], MAX_NAME_BYTES);
        assert_eq!((exact.text.len(), exact.truncated), (255, false));

        let long = escape(&[b'a'; 256], MAX_NAME_BYTES);
        assert_eq!((long.text.len(), long.truncated), (255, true));

        // The cap counts source bytes, so escaping can make the text longer than the cap.
        let escaped = escape(&[0; 300], MAX_NAME_BYTES);
        assert_eq!((escaped.text.len(), escaped.truncated), (255 * 4, true));
    }

    #[test]
    fn unescape_keeps_a_backslash_that_starts_no_escape() {
        assert_eq!(unescape("a\\b\\x4"), b"a\\b\\x4");
        assert_eq!(unescape("\\xZZ\\x41"), b"\\xZZA");
    }

    proptest! {
        #[test]
        fn unescape_never_panics(text in "\\PC{0,64}") {
            let _ = unescape(&text);
        }

        #[test]
        fn output_is_printable_ascii_and_reversible(
            bytes in prop::collection::vec(any::<u8>(), 0..400),
            cap in 0usize..400,
        ) {
            let escaped = escape(&bytes, cap);

            prop_assert!(escaped.text.bytes().all(|byte| matches!(byte, b' '..=b'~')));
            let kept = &bytes[..bytes.len().min(cap)];
            prop_assert_eq!(unescape(&escaped.text), kept);
            prop_assert_eq!(escaped.truncated, bytes.len() > cap);
        }
    }
}
