use std::io::{self, Read, Write};

use zeroize::Zeroizing;

use super::add::AddIdentity;
use crate::wire::{self, Reader, Writer};

pub(crate) const MAXIMUM_MESSAGE_LENGTH: usize = 256 * 1024;
pub const LENGTH_PREFIX_LENGTH: usize = 4;
const MESSAGE_TYPE_LENGTH: usize = 1;

pub const FAILURE: u8 = 5;
pub const SUCCESS: u8 = 6;
pub const REQUEST_IDENTITIES: u8 = 11;
pub const IDENTITIES_ANSWER: u8 = 12;
pub const SIGN_REQUEST: u8 = 13;
pub(crate) const SIGN_RESPONSE: u8 = 14;
pub(crate) const REMOVE_ALL_RSA_IDENTITIES: u8 = 9;
pub(crate) const ADD_IDENTITY: u8 = 17;
pub(crate) const REMOVE_IDENTITY: u8 = 18;
pub(crate) const REMOVE_ALL_IDENTITIES: u8 = 19;
pub(crate) const LOCK: u8 = 22;
pub(crate) const UNLOCK: u8 = 23;
pub(crate) const ADD_ID_CONSTRAINED: u8 = 25;
pub const EXTENSION: u8 = 27;
pub(crate) const EXTENSION_FAILURE: u8 = 28;
pub(crate) const EXTENSION_RESPONSE: u8 = 29;

pub const FAILURE_REPLY: [u8; 5] = [0, 0, 0, 1, FAILURE];
pub(crate) const SUCCESS_REPLY: [u8; 5] = [0, 0, 0, 1, SUCCESS];
pub(crate) const EXTENSION_FAILURE_REPLY: [u8; 5] = [0, 0, 0, 1, EXTENSION_FAILURE];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Request<'a> {
    RequestIdentities,
    Sign {
        key_blob: &'a [u8],
        data: &'a [u8],
        flags: u32,
    },
    AddIdentity(AddIdentity<'a>),
    RemoveIdentity {
        key_blob: &'a [u8],
    },
    RemoveAllIdentities,
    Lock {
        passphrase: &'a [u8],
    },
    Unlock {
        passphrase: &'a [u8],
    },
    Extension {
        name: &'a str,
        contents: &'a [u8],
    },
    Other {
        message_type: u8,
        contents: &'a [u8],
    },
}

impl<'a> Request<'a> {
    pub fn parse(message: &'a [u8]) -> wire::Result<Self> {
        let mut reader = Reader::new(message);
        match reader.u8()? {
            REQUEST_IDENTITIES => {
                reader.finish()?;
                Ok(Self::RequestIdentities)
            }
            SIGN_REQUEST => {
                let key_blob = reader.string()?;
                let data = reader.string()?;
                let flags = reader.u32()?;
                reader.finish()?;
                Ok(Self::Sign {
                    key_blob,
                    data,
                    flags,
                })
            }
            ADD_IDENTITY | ADD_ID_CONSTRAINED => {
                AddIdentity::parse(&mut reader).map(Self::AddIdentity)
            }
            REMOVE_IDENTITY => {
                let key_blob = reader.string()?;
                reader.finish()?;
                Ok(Self::RemoveIdentity { key_blob })
            }
            REMOVE_ALL_IDENTITIES | REMOVE_ALL_RSA_IDENTITIES => {
                reader.finish()?;
                Ok(Self::RemoveAllIdentities)
            }
            message_type @ (LOCK | UNLOCK) => {
                let passphrase = reader.text_bytes()?;
                reader.finish()?;
                Ok(if message_type == LOCK {
                    Self::Lock { passphrase }
                } else {
                    Self::Unlock { passphrase }
                })
            }
            EXTENSION => {
                let name = reader.str()?;
                Ok(Self::Extension {
                    name,
                    contents: reader.remaining(),
                })
            }
            message_type => Ok(Self::Other {
                message_type,
                contents: reader.remaining(),
            }),
        }
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub fn read_message(reader: &mut impl Read) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let mut prefix = [0; LENGTH_PREFIX_LENGTH];
    let mut filled = 0;
    while filled < LENGTH_PREFIX_LENGTH {
        match reader.read(&mut prefix[filled..]) {
            Ok(0) if filled == 0 => return Ok(None),
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(count) => filled += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    let length = usize::try_from(u32::from_be_bytes(prefix))
        .map_err(|_| invalid("the agent message is too long"))?;
    if length == 0 {
        return Err(invalid("the agent message is empty"));
    }
    if length > MAXIMUM_MESSAGE_LENGTH {
        return Err(invalid("the agent message is too long"));
    }
    let mut message = Zeroizing::new(vec![0; length]);
    reader.read_exact(&mut message)?;
    Ok(Some(message))
}

fn frame_header(output: &mut Vec<u8>, message_type: u8, body_length: usize) {
    let length = u32::try_from(MESSAGE_TYPE_LENGTH + body_length)
        .expect("an agent message is shorter than 4 GiB");
    output.put_u32(length);
    output.put_u8(message_type);
}

pub fn sign_response(signature_blob: &[u8]) -> Vec<u8> {
    let body_length = wire::string_length(signature_blob.len());
    let mut frame = Vec::with_capacity(LENGTH_PREFIX_LENGTH + MESSAGE_TYPE_LENGTH + body_length);
    frame_header(&mut frame, SIGN_RESPONSE, body_length);
    frame.put_string(signature_blob);
    frame
}

pub fn write_reply(writer: &mut impl Write, frame: &[u8]) -> io::Result<()> {
    writer.write_all(frame)?;
    writer.flush()
}

pub(crate) fn empty_frame(message_type: u8, body_length: usize) -> Vec<u8> {
    let mut frame = Vec::with_capacity(LENGTH_PREFIX_LENGTH + MESSAGE_TYPE_LENGTH + body_length);
    frame_header(&mut frame, message_type, body_length);
    frame
}

pub(crate) fn patch_length(frame: &mut [u8]) {
    let length = u32::try_from(frame.len() - LENGTH_PREFIX_LENGTH)
        .expect("an agent message is shorter than 4 GiB");
    frame[..LENGTH_PREFIX_LENGTH].copy_from_slice(&length.to_be_bytes());
}
