use base64ct::{Base64, Encoding as _};
use zeroize::Zeroizing;

use crate::wire::FormatError;

const LINE_LENGTH: usize = 70;
const MISSING_BEGIN: FormatError = FormatError("the armored text has no BEGIN line");
const MISSING_END: FormatError = FormatError("the armored text has no END line");
const BAD_BASE64: FormatError = FormatError("the armored text is not valid Base64");

pub fn decode(text: &str, label: &str) -> Result<Zeroizing<Vec<u8>>, FormatError> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let mut lines = text.lines().map(str::trim);
    lines
        .by_ref()
        .find(|line| *line == begin)
        .ok_or(MISSING_BEGIN)?;
    let mut encoded = Zeroizing::new(String::with_capacity(text.len()));
    for line in lines {
        if line == end {
            let mut decoded = Zeroizing::new(vec![0; encoded.len().div_ceil(4) * 3]);
            let length = Base64::decode(encoded.as_bytes(), &mut decoded)
                .map_err(|_| BAD_BASE64)?
                .len();
            decoded.truncate(length);
            return Ok(decoded);
        }
        encoded.push_str(line);
    }
    Err(MISSING_END)
}

pub fn encode(data: &[u8], label: &str) -> String {
    let encoded = Base64::encode_string(data);
    let mut text =
        String::with_capacity(encoded.len() + encoded.len() / LINE_LENGTH + 2 * label.len() + 40);
    text.push_str("-----BEGIN ");
    text.push_str(label);
    text.push_str("-----\n");
    for line in encoded.as_bytes().chunks(LINE_LENGTH) {
        text.push_str(std::str::from_utf8(line).expect("Base64 text is ASCII"));
        text.push('\n');
    }
    text.push_str("-----END ");
    text.push_str(label);
    text.push_str("-----\n");
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_with_line_wrapping() {
        let data: Vec<u8> = (0..=255).collect();
        let text = encode(&data, "TEST");
        assert!(text.lines().all(|line| line.len() <= LINE_LENGTH));
        assert_eq!(text.lines().count(), 2 + 344_usize.div_ceil(LINE_LENGTH));
        assert_eq!(*decode(&text, "TEST").unwrap(), data);
    }

    #[test]
    fn text_around_the_armor_is_ignored() {
        let text = format!("before\n{}after\n", encode(b"data", "TEST"));
        assert_eq!(*decode(&text, "TEST").unwrap(), b"data");
    }

    #[test]
    fn missing_lines_are_errors() {
        assert_eq!(decode("", "TEST"), Err(MISSING_BEGIN));
        assert_eq!(
            decode("-----BEGIN TEST-----\nZGF0YQ==\n", "TEST"),
            Err(MISSING_END)
        );
        assert_eq!(
            decode(&encode(b"data", "OTHER"), "TEST"),
            Err(MISSING_BEGIN)
        );
    }

    #[test]
    fn bad_base64_is_an_error() {
        assert_eq!(
            decode("-----BEGIN TEST-----\n!!!!\n-----END TEST-----\n", "TEST"),
            Err(BAD_BASE64)
        );
    }
}
