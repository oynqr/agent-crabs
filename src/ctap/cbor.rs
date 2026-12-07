use std::cmp::Ordering;
use std::fmt;

use minicbor::Decoder;
use minicbor::data::Type;

pub(crate) const MAXIMUM_DEPTH: usize = 8;
pub(crate) const MAXIMUM_ITEMS: u64 = 4096;

const MAJOR_UNSIGNED: u8 = 0;
const MAJOR_NEGATIVE: u8 = 1;
const MAJOR_BYTES: u8 = 2;
const MAJOR_TEXT: u8 = 3;
const MAJOR_ARRAY: u8 = 4;
const MAJOR_MAP: u8 = 5;
const SIMPLE_FALSE: u8 = 0xf4;
const SIMPLE_TRUE: u8 = 0xf5;
const SIMPLE_NULL: u8 = 0xf6;
const ONE_BYTE_ARGUMENT: u8 = 24;
const TWO_BYTE_ARGUMENT: u8 = 25;
const FOUR_BYTE_ARGUMENT: u8 = 26;
const EIGHT_BYTE_ARGUMENT: u8 = 27;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Unsigned(u64),
    Negative(u64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Value>),
    Map(Vec<(Value, Value)>),
    Bool(bool),
    Null,
}

impl Value {
    pub fn text(text: &str) -> Self {
        Self::Text(text.to_owned())
    }

    pub(crate) fn integer(number: i64) -> Self {
        match u64::try_from(number) {
            Ok(unsigned) => Self::Unsigned(unsigned),
            Err(_) => Self::Negative(number.unsigned_abs() - 1),
        }
    }

    pub(crate) fn as_unsigned(&self) -> Option<u64> {
        match self {
            Self::Unsigned(number) => Some(*number),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(bytes) => Some(bytes),
            _ => None,
        }
    }

    pub(crate) fn as_text(&self) -> Option<&str> {
        match self {
            Self::Text(text) => Some(text),
            _ => None,
        }
    }

    pub(crate) fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(boolean) => Some(*boolean),
            _ => None,
        }
    }

    pub(crate) fn as_array(&self) -> Option<&[Value]> {
        match self {
            Self::Array(items) => Some(items),
            _ => None,
        }
    }

    pub(crate) fn as_map(&self) -> Option<&[(Value, Value)]> {
        match self {
            Self::Map(entries) => Some(entries),
            _ => None,
        }
    }

    pub fn get(&self, key: &Value) -> Option<&Value> {
        self.as_map()?
            .iter()
            .find(|(candidate, _)| candidate == key)
            .map(|(_, value)| value)
    }

    pub(crate) fn get_unsigned_key(&self, key: u64) -> Option<&Value> {
        self.get(&Self::Unsigned(key))
    }

    pub(crate) fn get_text_key(&self, key: &str) -> Option<&Value> {
        self.as_map()?
            .iter()
            .find(|(candidate, _)| candidate.as_text() == Some(key))
            .map(|(_, value)| value)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CborError(pub &'static str);

impl fmt::Display for CborError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "the CBOR data isn't valid: {}", self.0)
    }
}

impl std::error::Error for CborError {}

impl From<minicbor::decode::Error> for CborError {
    fn from(_: minicbor::decode::Error) -> Self {
        Self("the data isn't well-formed")
    }
}

type Result<T> = std::result::Result<T, CborError>;

fn definite_length(length: Option<u64>, remaining: &mut u64) -> Result<u64> {
    let length = length.ok_or(CborError("indefinite lengths aren't permitted"))?;
    *remaining = remaining
        .checked_sub(length)
        .ok_or(CborError("the data has too many items"))?;
    Ok(length)
}

fn decode_value(decoder: &mut Decoder<'_>, depth: usize, remaining: &mut u64) -> Result<Value> {
    if depth > MAXIMUM_DEPTH {
        return Err(CborError("the data is nested too deeply"));
    }
    Ok(match decoder.datatype()? {
        Type::U8
        | Type::U16
        | Type::U32
        | Type::U64
        | Type::I8
        | Type::I16
        | Type::I32
        | Type::I64
        | Type::Int => {
            let value = i128::from(decoder.int()?);
            match u64::try_from(value) {
                Ok(unsigned) => Value::Unsigned(unsigned),
                Err(_) => Value::Negative(
                    u64::try_from(-1 - value).map_err(|_| CborError("an integer is too large"))?,
                ),
            }
        }
        Type::Bytes => Value::Bytes(decoder.bytes()?.to_vec()),
        Type::String => Value::Text(decoder.str()?.to_owned()),
        Type::Bool => Value::Bool(decoder.bool()?),
        Type::Null => {
            decoder.null()?;
            Value::Null
        }
        Type::Array => {
            let length = definite_length(decoder.array()?, remaining)?;
            let mut items = Vec::new();
            for _ in 0..length {
                items.push(decode_value(decoder, depth + 1, remaining)?);
            }
            Value::Array(items)
        }
        Type::Map => {
            let length = definite_length(decoder.map()?, remaining)?;
            let mut entries: Vec<(Value, Value)> = Vec::new();
            for _ in 0..length {
                let key = decode_value(decoder, depth + 1, remaining)?;
                if !matches!(
                    key,
                    Value::Unsigned(_) | Value::Negative(_) | Value::Text(_)
                ) {
                    return Err(CborError("a map key isn't an integer or a text"));
                }
                if entries.iter().any(|(existing, _)| *existing == key) {
                    return Err(CborError("a map key occurs two times"));
                }
                let value = decode_value(decoder, depth + 1, remaining)?;
                entries.push((key, value));
            }
            Value::Map(entries)
        }
        _ => return Err(CborError("the data type isn't supported")),
    })
}

pub(crate) fn decode_prefix(bytes: &[u8]) -> Result<(Value, usize)> {
    let mut decoder = Decoder::new(bytes);
    let mut remaining = MAXIMUM_ITEMS;
    let value = decode_value(&mut decoder, 0, &mut remaining)?;
    Ok((value, decoder.position()))
}

pub fn decode(bytes: &[u8]) -> Result<Value> {
    let (value, length) = decode_prefix(bytes)?;
    if length != bytes.len() {
        return Err(CborError("the data has bytes after the end"));
    }
    Ok(value)
}

fn put_head(output: &mut Vec<u8>, major: u8, argument: u64) {
    let major = major << 5;
    if let Ok(small) = u8::try_from(argument) {
        if small < ONE_BYTE_ARGUMENT {
            output.push(major | small);
        } else {
            output.extend_from_slice(&[major | ONE_BYTE_ARGUMENT, small]);
        }
    } else if let Ok(medium) = u16::try_from(argument) {
        output.push(major | TWO_BYTE_ARGUMENT);
        output.extend_from_slice(&medium.to_be_bytes());
    } else if let Ok(large) = u32::try_from(argument) {
        output.push(major | FOUR_BYTE_ARGUMENT);
        output.extend_from_slice(&large.to_be_bytes());
    } else {
        output.push(major | EIGHT_BYTE_ARGUMENT);
        output.extend_from_slice(&argument.to_be_bytes());
    }
}

fn length(length: usize) -> u64 {
    u64::try_from(length).expect("a length fits into 64 bits")
}

fn canonical_order(left: &[u8], right: &[u8]) -> Ordering {
    left.len().cmp(&right.len()).then_with(|| left.cmp(right))
}

pub(crate) fn encode_into(value: &Value, output: &mut Vec<u8>) {
    match value {
        Value::Unsigned(number) => put_head(output, MAJOR_UNSIGNED, *number),
        Value::Negative(number) => put_head(output, MAJOR_NEGATIVE, *number),
        Value::Bytes(bytes) => {
            put_head(output, MAJOR_BYTES, length(bytes.len()));
            output.extend_from_slice(bytes);
        }
        Value::Text(text) => {
            put_head(output, MAJOR_TEXT, length(text.len()));
            output.extend_from_slice(text.as_bytes());
        }
        Value::Bool(false) => output.push(SIMPLE_FALSE),
        Value::Bool(true) => output.push(SIMPLE_TRUE),
        Value::Null => output.push(SIMPLE_NULL),
        Value::Array(items) => {
            put_head(output, MAJOR_ARRAY, length(items.len()));
            for item in items {
                encode_into(item, output);
            }
        }
        Value::Map(entries) => {
            let mut encoded: Vec<(Vec<u8>, &Value)> = entries
                .iter()
                .map(|(key, value)| (encode(key), value))
                .collect();
            encoded.sort_by(|left, right| canonical_order(&left.0, &right.0));
            put_head(output, MAJOR_MAP, length(encoded.len()));
            for (key, value) in encoded {
                output.extend_from_slice(&key);
                encode_into(value, output);
            }
        }
    }
}

pub fn encode(value: &Value) -> Vec<u8> {
    let mut output = Vec::new();
    encode_into(value, &mut output);
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn rfc_8949_examples_round_trip() {
        let examples = [
            ("00", Value::Unsigned(0)),
            ("17", Value::Unsigned(23)),
            ("1818", Value::Unsigned(24)),
            ("1903e8", Value::Unsigned(1000)),
            ("1a000f4240", Value::Unsigned(1_000_000)),
            ("1b000000e8d4a51000", Value::Unsigned(1_000_000_000_000)),
            ("1bffffffffffffffff", Value::Unsigned(u64::MAX)),
            ("20", Value::integer(-1)),
            ("3863", Value::integer(-100)),
            ("3bffffffffffffffff", Value::Negative(u64::MAX)),
            ("4401020304", Value::Bytes(vec![1, 2, 3, 4])),
            ("6449455446", Value::text("IETF")),
            ("f4", Value::Bool(false)),
            ("f5", Value::Bool(true)),
            ("f6", Value::Null),
            (
                "8301820203820405",
                Value::Array(vec![
                    Value::Unsigned(1),
                    Value::Array(vec![Value::Unsigned(2), Value::Unsigned(3)]),
                    Value::Array(vec![Value::Unsigned(4), Value::Unsigned(5)]),
                ]),
            ),
            (
                "a201020304",
                Value::Map(vec![
                    (Value::Unsigned(1), Value::Unsigned(2)),
                    (Value::Unsigned(3), Value::Unsigned(4)),
                ]),
            ),
        ];
        for (encoded, value) in examples {
            assert_eq!(decode(&hex(encoded)).unwrap(), value, "{encoded}");
            assert_eq!(encode(&value), hex(encoded), "{encoded}");
        }
    }

    #[test]
    fn map_keys_are_in_canonical_order() {
        let value = Value::Map(vec![
            (Value::text("aa"), Value::Unsigned(0)),
            (Value::text("b"), Value::Unsigned(0)),
            (Value::integer(-1), Value::Unsigned(0)),
            (Value::Unsigned(10), Value::Unsigned(0)),
            (Value::Unsigned(100), Value::Unsigned(0)),
        ]);
        assert_eq!(encode(&value), hex("a50a00200018640061620062616100"));
    }

    #[test]
    fn invalid_data_is_rejected() {
        let invalid = [
            ("5f42010243030405ff", "indefinite bytes"),
            ("9f0102ff", "indefinite array"),
            ("bf0102ff", "indefinite map"),
            ("a2010201", "truncated map"),
            ("a201020103", "duplicate key"),
            ("a1f5f5", "boolean key"),
            ("0000", "trailing data"),
            ("c11a514b67b0", "tag"),
            ("f93c00", "float"),
            ("62c328", "invalid UTF-8"),
            ("1b0000", "truncated integer"),
            ("9a00010000", "too many items"),
        ];
        for (encoded, name) in invalid {
            assert!(decode(&hex(encoded)).is_err(), "{name}");
        }
    }

    #[test]
    fn deep_nesting_is_rejected() {
        let mut nested = vec![0x81; MAXIMUM_DEPTH];
        nested.push(0x00);
        assert!(decode(&nested).is_ok());
        let mut too_deep = vec![0x81; MAXIMUM_DEPTH + 1];
        too_deep.push(0x00);
        assert_eq!(
            decode(&too_deep).unwrap_err(),
            CborError("the data is nested too deeply")
        );
    }

    #[test]
    fn lookups_find_values() {
        let value = Value::Map(vec![
            (Value::Unsigned(1), Value::text("one")),
            (Value::text("up"), Value::Bool(true)),
        ]);
        assert_eq!(
            value.get_unsigned_key(1).and_then(Value::as_text),
            Some("one")
        );
        assert_eq!(
            value.get_text_key("up").and_then(Value::as_bool),
            Some(true)
        );
        assert_eq!(value.get_unsigned_key(2), None);
    }
}
