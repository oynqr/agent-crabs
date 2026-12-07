use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FormatError(pub &'static str);

impl fmt::Display for FormatError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.0)
    }
}

impl std::error::Error for FormatError {}

pub type Result<T> = std::result::Result<T, FormatError>;

const TRUNCATED: FormatError = FormatError("the data is too short");
const TRAILING_DATA: FormatError = FormatError("the data has unexpected bytes at the end");
const WRONG_LENGTH: FormatError = FormatError("a string has the wrong length");
const NOT_UTF8: FormatError = FormatError("a string isn't valid UTF-8");
const NUL_IN_TEXT: FormatError = FormatError("a string contains a NUL character");
pub(crate) const NEGATIVE_NUMBER: FormatError = FormatError("a number is negative");
pub(crate) const NUMBER_TOO_LARGE: FormatError = FormatError("a number is too large");

pub const NEGATIVE_SIGN_BIT: u8 = 0x80;

pub(crate) fn unsigned_number(bytes: &[u8]) -> Result<&[u8]> {
    if bytes
        .first()
        .is_some_and(|first| first & NEGATIVE_SIGN_BIT != 0)
    {
        return Err(NEGATIVE_NUMBER);
    }
    let start = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(bytes.len());
    Ok(&bytes[start..])
}

pub(crate) fn fixed_number<const N: usize>(bytes: &[u8]) -> Result<[u8; N]> {
    let digits = unsigned_number(bytes)?;
    if digits.len() > N {
        return Err(NUMBER_TOO_LARGE);
    }
    let mut fixed = [0; N];
    fixed[N - digits.len()..].copy_from_slice(digits);
    Ok(fixed)
}

#[derive(Clone)]
pub struct Reader<'a> {
    data: &'a [u8],
}

impl fmt::Debug for Reader<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Reader")
            .field("remaining", &self.data.len())
            .finish()
    }
}

impl<'a> Reader<'a> {
    pub const fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    pub const fn remaining(&self) -> &'a [u8] {
        self.data
    }

    pub const fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    pub fn bytes(&mut self, length: usize) -> Result<&'a [u8]> {
        let (head, tail) = self.data.split_at_checked(length).ok_or(TRUNCATED)?;
        self.data = tail;
        Ok(head)
    }

    pub fn array<const N: usize>(&mut self) -> Result<&'a [u8; N]> {
        let (head, tail) = self.data.split_first_chunk::<N>().ok_or(TRUNCATED)?;
        self.data = tail;
        Ok(head)
    }

    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }

    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(*self.array()?))
    }

    pub fn string(&mut self) -> Result<&'a [u8]> {
        let length = usize::try_from(self.u32()?).map_err(|_| TRUNCATED)?;
        self.bytes(length)
    }

    pub(crate) fn text_bytes(&mut self) -> Result<&'a [u8]> {
        let bytes = self.string()?;
        if bytes.contains(&0) {
            return Err(NUL_IN_TEXT);
        }
        Ok(bytes)
    }

    pub fn str(&mut self) -> Result<&'a str> {
        std::str::from_utf8(self.text_bytes()?).map_err(|_| NOT_UTF8)
    }

    pub(crate) fn fixed_string<const N: usize>(&mut self) -> Result<&'a [u8; N]> {
        self.string()?.try_into().map_err(|_| WRONG_LENGTH)
    }

    pub(crate) fn sized_string<T: for<'b> TryFrom<&'b [u8]>>(&mut self) -> Result<T> {
        T::try_from(self.string()?).map_err(|_| WRONG_LENGTH)
    }

    pub fn finish(self) -> Result<()> {
        if self.data.is_empty() {
            Ok(())
        } else {
            Err(TRAILING_DATA)
        }
    }
}

pub trait Writer {
    fn put_u8(&mut self, value: u8);
    fn put_u32(&mut self, value: u32);
    fn put_bytes(&mut self, value: &[u8]);
    fn put_string(&mut self, value: &[u8]);

    fn put_str(&mut self, value: &str) {
        self.put_string(value.as_bytes());
    }

    fn put_mpint(&mut self, unsigned: &[u8]) {
        let start = unsigned
            .iter()
            .position(|byte| *byte != 0)
            .unwrap_or(unsigned.len());
        let digits = &unsigned[start..];
        let sign_byte = digits
            .first()
            .is_some_and(|first| first & NEGATIVE_SIGN_BIT != 0);
        let length = digits.len() + usize::from(sign_byte);
        self.put_u32(u32::try_from(length).expect("an SSH number is shorter than 4 GiB"));
        if sign_byte {
            self.put_u8(0);
        }
        self.put_bytes(digits);
    }
}

impl Writer for Vec<u8> {
    fn put_u8(&mut self, value: u8) {
        self.push(value);
    }

    fn put_u32(&mut self, value: u32) {
        self.extend_from_slice(&value.to_be_bytes());
    }

    fn put_bytes(&mut self, value: &[u8]) {
        self.extend_from_slice(value);
    }

    fn put_string(&mut self, value: &[u8]) {
        let length = u32::try_from(value.len()).expect("an SSH string is shorter than 4 GiB");
        self.put_u32(length);
        self.extend_from_slice(value);
    }
}

pub(crate) const fn string_length(content_length: usize) -> usize {
    size_of::<u32>() + content_length
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_use_the_shortest_positive_encoding() {
        let mut data = Vec::new();
        data.put_mpint(&[0, 0, 0x7f, 1]);
        data.put_mpint(&[0, 0x80]);
        data.put_mpint(&[0, 0]);
        assert_eq!(data, [0, 0, 0, 2, 0x7f, 1, 0, 0, 0, 2, 0, 0x80, 0, 0, 0, 0]);
        let mut reader = Reader::new(&data);
        assert_eq!(
            fixed_number::<4>(reader.string().unwrap()),
            Ok([0, 0, 0x7f, 1])
        );
        assert_eq!(fixed_number::<1>(reader.string().unwrap()), Ok([0x80]));
        assert_eq!(fixed_number::<2>(reader.string().unwrap()), Ok([0, 0]));
        assert_eq!(fixed_number::<1>(&[1, 0]), Err(NUMBER_TOO_LARGE));
        assert_eq!(unsigned_number(&[0x80]), Err(NEGATIVE_NUMBER));
    }

    #[test]
    fn reads_what_the_writer_writes() {
        let mut data = Vec::new();
        data.put_u8(7);
        data.put_u32(0x0102_0304);
        data.put_string(b"blob");
        data.put_str("text");
        data.put_bytes(&[9, 9]);
        let mut reader = Reader::new(&data);
        assert_eq!(reader.u8().unwrap(), 7);
        assert_eq!(reader.u32().unwrap(), 0x0102_0304);
        assert_eq!(reader.string().unwrap(), b"blob");
        assert_eq!(reader.str().unwrap(), "text");
        assert_eq!(reader.array::<2>().unwrap(), &[9, 9]);
        reader.finish().unwrap();
    }

    #[test]
    fn string_length_counts_the_length_prefix() {
        let mut data = Vec::new();
        data.put_string(b"abc");
        assert_eq!(data.len(), string_length(3));
    }

    #[test]
    fn truncated_string_is_an_error() {
        let data = [0, 0, 0, 5, b'a'];
        assert_eq!(Reader::new(&data).string(), Err(TRUNCATED));
    }

    #[test]
    fn truncated_integer_is_an_error() {
        assert_eq!(Reader::new(&[0, 0, 1]).u32(), Err(TRUNCATED));
        assert_eq!(Reader::new(&[]).u8(), Err(TRUNCATED));
    }

    #[test]
    fn huge_length_is_an_error() {
        let data = [0xff, 0xff, 0xff, 0xff, 0];
        assert_eq!(Reader::new(&data).string(), Err(TRUNCATED));
    }

    #[test]
    fn trailing_data_is_an_error() {
        let reader = Reader::new(&[1]);
        assert_eq!(reader.finish(), Err(TRAILING_DATA));
    }

    #[test]
    fn invalid_utf8_is_an_error() {
        let mut data = Vec::new();
        data.put_string(&[0xff]);
        assert_eq!(Reader::new(&data).str(), Err(NOT_UTF8));
        let mut with_nul = Vec::new();
        with_nul.put_string(b"a\0b");
        assert_eq!(Reader::new(&with_nul).str(), Err(NUL_IN_TEXT));
        assert_eq!(Reader::new(&with_nul).text_bytes(), Err(NUL_IN_TEXT));
        assert_eq!(
            format!("{:?}", Reader::new(&with_nul)),
            "Reader { remaining: 7 }"
        );
    }

    #[test]
    fn sized_string_checks_the_length() {
        let mut data = Vec::new();
        data.put_string(&[1, 2, 3]);
        assert_eq!(Reader::new(&data).sized_string::<[u8; 3]>(), Ok([1, 2, 3]));
        assert_eq!(
            Reader::new(&data).sized_string::<[u8; 4]>(),
            Err(WRONG_LENGTH)
        );
        assert_eq!(
            Reader::new(&data[..data.len() - 1]).sized_string::<[u8; 3]>(),
            Err(TRUNCATED)
        );
    }

    #[test]
    fn fixed_string_checks_the_length() {
        let mut data = Vec::new();
        data.put_string(b"ab");
        assert_eq!(Reader::new(&data).fixed_string::<2>().unwrap(), b"ab");
        assert_eq!(Reader::new(&data).fixed_string::<3>(), Err(WRONG_LENGTH));
    }
}
