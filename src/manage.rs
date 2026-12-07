use clap::ValueEnum;
use zeroize::Zeroizing;

use crate::agent::message::{LENGTH_PREFIX_LENGTH, SUCCESS};
use crate::keyfile::SALT_SECRET_ID_LENGTH;
use crate::wire::{self, FormatError, Reader, Writer as _};

pub const LIST_EXTENSION: &str = "list@agent-crabs";
pub const STATUS_EXTENSION: &str = "status@agent-crabs";
pub(crate) const SALT_EXPORT_EXTENSION: &str = "salt-secret-export@agent-crabs";
pub(crate) const SALT_IMPORT_EXTENSION: &str = "salt-secret-import@agent-crabs";
pub(crate) const SALT_GENERATE_EXTENSION: &str = "salt-secret-generate@agent-crabs";
pub(crate) const KEYGEN_EXTENSION: &str = "keygen@agent-crabs";
pub(crate) const IMPORT_EXTENSION: &str = "import@agent-crabs";
pub(crate) const ENROLL_EXTENSION: &str = "enroll@agent-crabs";
pub(crate) const UNENROLL_EXTENSION: &str = "unenroll@agent-crabs";
pub(crate) const DELETE_EXTENSION: &str = "delete@agent-crabs";
pub const EXPORT_EXTENSION: &str = "export@agent-crabs";
pub(crate) const CERTIFY_EXTENSION: &str = "certify@agent-crabs";
pub(crate) const UNCERTIFY_EXTENSION: &str = "uncertify@agent-crabs";
pub(crate) const FORGET_EXTENSION: &str = "forget@agent-crabs";
pub(crate) const FORGET_TERMINAL: u8 = 0;
pub(crate) const FORGET_ALL: u8 = 1;

const OUTCOME_DONE: u8 = 0;
const MLDSA44_ED25519_CODE: u8 = 0;
const MLDSA87_P384_CODE: u8 = 1;
const OUTCOME_REFUSED: u8 = 1;
const COUNT_LENGTH: usize = 4;
const SOURCE_AND_HIDDEN_LENGTH: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Declared,
    State,
    Runtime,
}

impl Source {
    const fn code(self) -> u8 {
        match self {
            Self::Declared => 0,
            Self::State => 1,
            Self::Runtime => 2,
        }
    }

    const fn from_code(code: u8) -> Result<Self, FormatError> {
        match code {
            0 => Ok(Self::Declared),
            1 => Ok(Self::State),
            2 => Ok(Self::Runtime),
            _ => Err(FormatError("unknown key source")),
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Declared => "declared",
            Self::State => "stored",
            Self::Runtime => "added",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaltOrigin {
    Declared,
    Stored,
    Generated,
    Missing,
}

impl SaltOrigin {
    const fn code(self) -> u8 {
        match self {
            Self::Declared => 0,
            Self::Stored => 1,
            Self::Generated => 2,
            Self::Missing => 3,
        }
    }

    const fn from_code(code: u8) -> Result<Self, FormatError> {
        match code {
            0 => Ok(Self::Declared),
            1 => Ok(Self::Stored),
            2 => Ok(Self::Generated),
            3 => Ok(Self::Missing),
            _ => Err(FormatError("unknown salt secret origin")),
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Declared => "declared",
            Self::Stored => "stored",
            Self::Generated => "generated",
            Self::Missing => "missing",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyInfo {
    pub line: String,
    pub source: Source,
    pub hidden: bool,
    pub labels: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyList {
    pub keys: Vec<KeyInfo>,
    pub problems: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    pub locked: bool,
    pub keys: u32,
    pub hidden: u32,
    pub tickets: u32,
    pub salt: SaltOrigin,
    pub(crate) salt_id: Option<[u8; SALT_SECRET_ID_LENGTH]>,
    pub(crate) salt_exported: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub(crate) enum KeyAlgorithm {
    #[default]
    #[value(name = "mldsa44-ed25519")]
    MlDsa44Ed25519,
    #[value(name = "mldsa87-p384")]
    MlDsa87P384,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeygenRequest {
    pub comment: String,
    pub(crate) minimum_devices: u32,
    pub(crate) user_verification: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EnrollRequest {
    pub fingerprint: String,
    pub(crate) user_verification: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UnenrollRequest {
    pub fingerprint: String,
    pub(crate) security_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Made {
    pub line: String,
    pub(crate) notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome<'a> {
    Done(&'a [u8]),
    Refused(&'a str),
}

fn put_count(output: &mut Vec<u8>, count: usize) {
    output.put_u32(u32::try_from(count).unwrap_or(u32::MAX));
}

fn put_strings(output: &mut Vec<u8>, values: &[String]) {
    put_count(output, values.len());
    for value in values {
        output.put_str(value);
    }
}

fn strings(reader: &mut Reader<'_>) -> Result<Vec<String>, FormatError> {
    let count = reader.u32()?;
    let mut values = Vec::new();
    for _ in 0..count {
        values.push(reader.str()?.to_owned());
    }
    Ok(values)
}

fn boolean(reader: &mut Reader<'_>) -> Result<bool, FormatError> {
    match reader.u8()? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(FormatError("unknown boolean value")),
    }
}

pub fn reply(outcome: &Outcome<'_>, message: &mut Vec<u8>) {
    message.put_u8(SUCCESS);
    match outcome {
        Outcome::Done(payload) => {
            message.put_u8(OUTCOME_DONE);
            message.extend_from_slice(payload);
        }
        Outcome::Refused(reason) => {
            message.put_u8(OUTCOME_REFUSED);
            message.put_str(reason);
        }
    }
}

pub(crate) fn parse_reply(contents: &[u8]) -> Result<Outcome<'_>, FormatError> {
    let mut reader = Reader::new(contents);
    match reader.u8()? {
        OUTCOME_DONE => Ok(Outcome::Done(&contents[1..])),
        OUTCOME_REFUSED => {
            let reason = reader.str()?;
            reader.finish()?;
            Ok(Outcome::Refused(reason))
        }
        _ => Err(FormatError("unknown outcome")),
    }
}

fn strings_length(values: &[String]) -> usize {
    COUNT_LENGTH
        + values
            .iter()
            .map(|value| wire::string_length(value.len()))
            .sum::<usize>()
}

pub(crate) fn encode_list(list: &KeyList) -> Vec<u8> {
    let keys_length: usize = list
        .keys
        .iter()
        .map(|key| {
            wire::string_length(key.line.len())
                + SOURCE_AND_HIDDEN_LENGTH
                + strings_length(&key.labels)
        })
        .sum();
    let mut output =
        Vec::with_capacity(COUNT_LENGTH + keys_length + strings_length(&list.problems));
    put_count(&mut output, list.keys.len());
    for key in &list.keys {
        output.put_str(&key.line);
        output.put_u8(key.source.code());
        output.put_u8(u8::from(key.hidden));
        put_strings(&mut output, &key.labels);
    }
    put_strings(&mut output, &list.problems);
    output
}

pub(crate) fn decode_list(payload: &[u8]) -> Result<KeyList, FormatError> {
    let mut reader = Reader::new(payload);
    let count = reader.u32()?;
    let mut keys = Vec::new();
    for _ in 0..count {
        keys.push(KeyInfo {
            line: reader.str()?.to_owned(),
            source: Source::from_code(reader.u8()?)?,
            hidden: boolean(&mut reader)?,
            labels: strings(&mut reader)?,
        });
    }
    let problems = strings(&mut reader)?;
    reader.finish()?;
    Ok(KeyList { keys, problems })
}

pub(crate) fn encode_status(status: &Status) -> Vec<u8> {
    let mut output = Vec::new();
    output.put_u8(u8::from(status.locked));
    output.put_u32(status.keys);
    output.put_u32(status.hidden);
    output.put_u32(status.tickets);
    output.put_u8(status.salt.code());
    output.put_string(status.salt_id.as_ref().map_or(&[][..], |id| &id[..]));
    output.put_u8(u8::from(status.salt_exported));
    output
}

pub(crate) fn decode_status(payload: &[u8]) -> Result<Status, FormatError> {
    let mut reader = Reader::new(payload);
    let locked = boolean(&mut reader)?;
    let keys = reader.u32()?;
    let hidden = reader.u32()?;
    let tickets = reader.u32()?;
    let salt = SaltOrigin::from_code(reader.u8()?)?;
    let id = reader.string()?;
    let salt_id = match id.len() {
        0 => None,
        SALT_SECRET_ID_LENGTH => Some(id.try_into().map_err(|_| FormatError("bad salt id"))?),
        _ => return Err(FormatError("the salt secret id has a wrong length")),
    };
    let salt_exported = boolean(&mut reader)?;
    reader.finish()?;
    Ok(Status {
        locked,
        keys,
        hidden,
        tickets,
        salt,
        salt_id,
        salt_exported,
    })
}

fn encode_fields(request: &KeygenRequest) -> Vec<u8> {
    let mut output = Vec::new();
    output.put_str(&request.comment);
    output.put_u32(request.minimum_devices);
    output.put_u8(u8::from(request.user_verification));
    output
}

pub(crate) fn encode_keygen(request: &KeygenRequest, algorithm: KeyAlgorithm) -> Vec<u8> {
    let mut output = encode_fields(request);
    output.put_u8(match algorithm {
        KeyAlgorithm::MlDsa44Ed25519 => MLDSA44_ED25519_CODE,
        KeyAlgorithm::MlDsa87P384 => MLDSA87_P384_CODE,
    });
    output
}

fn keygen_fields(reader: &mut Reader<'_>) -> Result<KeygenRequest, FormatError> {
    Ok(KeygenRequest {
        comment: reader.str()?.to_owned(),
        minimum_devices: reader.u32()?,
        user_verification: boolean(reader)?,
    })
}

pub(crate) fn decode_keygen(contents: &[u8]) -> Result<(KeygenRequest, KeyAlgorithm), FormatError> {
    let mut reader = Reader::new(contents);
    let request = keygen_fields(&mut reader)?;
    let algorithm = match reader.u8()? {
        MLDSA44_ED25519_CODE => KeyAlgorithm::MlDsa44Ed25519,
        MLDSA87_P384_CODE => KeyAlgorithm::MlDsa87P384,
        _ => return Err(FormatError("unknown key algorithm")),
    };
    reader.finish()?;
    Ok((request, algorithm))
}

pub(crate) fn encode_import(request: &KeygenRequest, private_key: &str) -> Zeroizing<Vec<u8>> {
    let fields = encode_fields(request);
    let mut output = Zeroizing::new(Vec::with_capacity(
        fields.len() + LENGTH_PREFIX_LENGTH + private_key.len(),
    ));
    output.extend_from_slice(&fields);
    output.put_str(private_key);
    output
}

pub(crate) fn decode_import(contents: &[u8]) -> Result<(KeygenRequest, &str), FormatError> {
    let mut reader = Reader::new(contents);
    let request = keygen_fields(&mut reader)?;
    let private_key = reader.str()?;
    reader.finish()?;
    Ok((request, private_key))
}

pub(crate) fn encode_enroll(request: &EnrollRequest) -> Vec<u8> {
    let mut output = Vec::new();
    output.put_str(&request.fingerprint);
    output.put_u8(u8::from(request.user_verification));
    output
}

pub(crate) fn decode_enroll(contents: &[u8]) -> Result<EnrollRequest, FormatError> {
    let mut reader = Reader::new(contents);
    let fingerprint = reader.str()?.to_owned();
    let user_verification = boolean(&mut reader)?;
    reader.finish()?;
    Ok(EnrollRequest {
        fingerprint,
        user_verification,
    })
}

pub(crate) fn encode_unenroll(request: &UnenrollRequest) -> Vec<u8> {
    let mut output = Vec::new();
    output.put_str(&request.fingerprint);
    output.put_str(&request.security_key);
    output
}

pub(crate) fn decode_unenroll(contents: &[u8]) -> Result<UnenrollRequest, FormatError> {
    let mut reader = Reader::new(contents);
    let fingerprint = reader.str()?.to_owned();
    let security_key = reader.str()?.to_owned();
    reader.finish()?;
    Ok(UnenrollRequest {
        fingerprint,
        security_key,
    })
}

pub(crate) fn encode_text(text: &str) -> Vec<u8> {
    let mut output = Vec::with_capacity(LENGTH_PREFIX_LENGTH + text.len());
    output.put_str(text);
    output
}

pub(crate) fn decode_text(contents: &[u8]) -> Result<String, FormatError> {
    let mut reader = Reader::new(contents);
    let text = reader.str()?.to_owned();
    reader.finish()?;
    Ok(text)
}

pub fn encode_fingerprint(fingerprint: &str) -> Vec<u8> {
    encode_text(fingerprint)
}

pub(crate) fn decode_fingerprint(contents: &[u8]) -> Result<String, FormatError> {
    decode_text(contents)
}

pub(crate) fn encode_made(made: &Made) -> Vec<u8> {
    let mut output = Vec::new();
    output.put_str(&made.line);
    put_strings(&mut output, &made.notes);
    output
}

pub(crate) fn decode_made(payload: &[u8]) -> Result<Made, FormatError> {
    let mut reader = Reader::new(payload);
    let line = reader.str()?.to_owned();
    let notes = strings(&mut reader)?;
    reader.finish()?;
    Ok(Made { line, notes })
}

#[cfg(test)]
mod tests;
