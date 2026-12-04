use sha2::{Digest as _, Sha256};

use crate::key::Fingerprint;
use crate::prompt::Purpose;
use crate::sshsig::SignedData;
use crate::wire::{self, FormatError, Reader};

pub const USERAUTH_REQUEST: u8 = 50;
pub const CONNECTION_SERVICE: &[u8] = b"ssh-connection";
pub const PUBLICKEY_METHOD: &[u8] = b"publickey";
pub const HOSTBOUND_METHOD: &[u8] = b"publickey-hostbound-v00@openssh.com";
const SIGNATURE_FOLLOWS: u8 = 1;

const NOT_USERAUTH: FormatError = FormatError("the data is not a user authentication request");
const EMPTY_SESSION_ID: FormatError = FormatError("the session identifier is empty");
const OTHER_SERVICE: FormatError = FormatError("the request is not for the connection service");
const OTHER_METHOD: FormatError = FormatError("the request uses an unknown method");
const NO_SIGNATURE: FormatError = FormatError("the request does not ask for a signature");
const OTHER_ALGORITHM: FormatError = FormatError("the request names another algorithm");
const OTHER_KEY: FormatError = FormatError("the request names another key");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UserAuthentication<'a> {
    pub session_id: &'a [u8],
    pub user: &'a [u8],
    pub host_key: Option<&'a [u8]>,
}

impl<'a> UserAuthentication<'a> {
    pub fn parse(data: &'a [u8], key_blob: &[u8]) -> wire::Result<Self> {
        let mut reader = Reader::new(data);
        let session_id = reader.string()?;
        if session_id.is_empty() {
            return Err(EMPTY_SESSION_ID);
        }
        if reader.u8()? != USERAUTH_REQUEST {
            return Err(NOT_USERAUTH);
        }
        let user = reader.text_bytes()?;
        if reader.text_bytes()? != CONNECTION_SERVICE {
            return Err(OTHER_SERVICE);
        }
        let method = reader.text_bytes()?;
        if reader.u8()? != SIGNATURE_FOLLOWS {
            return Err(NO_SIGNATURE);
        }
        let algorithm = reader.text_bytes()?;
        if algorithm != Reader::new(key_blob).text_bytes()? {
            return Err(OTHER_ALGORITHM);
        }
        if reader.string()? != key_blob {
            return Err(OTHER_KEY);
        }
        let host_key = match method {
            HOSTBOUND_METHOD => {
                let host_key = reader.string()?;
                Reader::new(host_key).str()?;
                Some(host_key)
            }
            PUBLICKEY_METHOD => None,
            _ => return Err(OTHER_METHOD),
        };
        reader.finish()?;
        Ok(Self {
            session_id,
            user,
            host_key,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignPurpose<'a> {
    UserAuthentication(UserAuthentication<'a>),
    Signature(SignedData<'a>),
    Unknown,
}

impl<'a> SignPurpose<'a> {
    pub fn parse(data: &'a [u8], key_blob: &[u8]) -> Self {
        if let Ok(request) = UserAuthentication::parse(data, key_blob) {
            return Self::UserAuthentication(request);
        }
        if let Ok(signed) = SignedData::parse(data) {
            return Self::Signature(signed);
        }
        Self::Unknown
    }

    pub const fn is_websafe(&self) -> bool {
        !matches!(self, Self::Unknown)
    }

    pub fn describe(&self) -> Purpose {
        match self {
            Self::UserAuthentication(request) => Purpose::UserAuthentication {
                user: String::from_utf8_lossy(request.user).into_owned(),
                host_key: request
                    .host_key
                    .map(|blob| Fingerprint(Sha256::digest(blob).into()).to_string()),
            },
            Self::Signature(signed) => Purpose::Signature {
                namespace: signed.namespace.to_owned(),
            },
            Self::Unknown => Purpose::Unknown,
        }
    }
}

pub fn requires_websafe_check(application: &str) -> bool {
    !application.starts_with("ssh:")
}
