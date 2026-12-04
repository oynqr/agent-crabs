use std::fmt;

use sha2::{Digest as _, Sha256};

use crate::hostkey::HostKey;
use crate::key::Fingerprint;
use crate::wire::{FormatError, Reader};

pub const MAXIMUM_SESSION_BINDS: usize = 16;
pub const MAXIMUM_SESSION_ID_LENGTH: usize = 128;
pub const MAXIMUM_HOST_KEY_LENGTH: usize = 32 * 1024;
pub const UNVERIFIED_HOST: &str = "a host that the agent did not verify";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BindError {
    Format(FormatError),
    SessionIdTooLong,
    HostKeyTooLong,
    HostKey(FormatError),
    Signature,
    AfterAuthentication,
    OtherHostKey,
    TooMany,
}

impl fmt::Display for BindError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Format(error) => write!(formatter, "the session bind is not valid: {error}"),
            Self::SessionIdTooLong => formatter.write_str("the session identifier is too long"),
            Self::HostKeyTooLong => formatter.write_str("the host key is too long"),
            Self::HostKey(error) => write!(formatter, "the host key is not usable: {error}"),
            Self::Signature => formatter.write_str("the host key signature is not valid"),
            Self::AfterAuthentication => formatter
                .write_str("the connection is already bound to a session for authentication"),
            Self::OtherHostKey => {
                formatter.write_str("the session is already bound to another host key")
            }
            Self::TooMany => formatter.write_str("the connection has too many session binds"),
        }
    }
}

impl From<FormatError> for BindError {
    fn from(error: FormatError) -> Self {
        Self::Format(error)
    }
}

#[derive(Debug, Clone)]
pub struct SessionBind {
    record: Box<[u8]>,
    session_id_length: u8,
    forwarded: bool,
}

impl SessionBind {
    fn new(session_id: &[u8], host_key: &[u8], forwarded: bool) -> Result<Self, BindError> {
        let session_id_length =
            u8::try_from(session_id.len()).map_err(|_| BindError::SessionIdTooLong)?;
        let mut record = Vec::with_capacity(session_id.len() + host_key.len());
        record.extend_from_slice(session_id);
        record.extend_from_slice(host_key);
        Ok(Self {
            record: record.into_boxed_slice(),
            session_id_length,
            forwarded,
        })
    }

    pub fn session_id(&self) -> &[u8] {
        &self.record[..usize::from(self.session_id_length)]
    }

    pub fn host_key(&self) -> &[u8] {
        &self.record[usize::from(self.session_id_length)..]
    }

    pub const fn forwarded(&self) -> bool {
        self.forwarded
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindOutcome {
    Recorded,
    AlreadyRecorded,
}

#[derive(Debug, Default)]
pub struct Session {
    binds: Vec<SessionBind>,
    bind_attempted: bool,
    bind_failed: bool,
    forwarding_seen: bool,
}

impl Session {
    pub fn binds(&self) -> &[SessionBind] {
        &self.binds
    }

    pub const fn bind_attempted(&self) -> bool {
        self.bind_attempted
    }

    pub const fn bind_failed(&self) -> bool {
        self.bind_failed
    }

    pub const fn forwarding_seen(&self) -> bool {
        self.forwarding_seen
    }

    pub fn forwarding_chain(&self) -> Vec<String> {
        let mut chain: Vec<String> = self
            .binds
            .iter()
            .filter(|bind| bind.forwarded)
            .map(|bind| Fingerprint(Sha256::digest(bind.host_key()).into()).to_string())
            .collect();
        if self.bind_failed {
            chain.push(UNVERIFIED_HOST.into());
        }
        chain
    }

    pub fn bind(&mut self, contents: &[u8]) -> Result<(BindOutcome, HostKey), BindError> {
        self.bind_attempted = true;
        let result = self.try_bind(contents);
        if result.is_err() {
            self.bind_failed = true;
        }
        result
    }

    fn try_bind(&mut self, contents: &[u8]) -> Result<(BindOutcome, HostKey), BindError> {
        let mut reader = Reader::new(contents);
        let host_key_blob = reader.string()?;
        let session_id = reader.string()?;
        let signature = reader.string()?;
        let forwarded = reader.u8()? != 0;
        self.forwarding_seen |= forwarded;
        if session_id.len() > MAXIMUM_SESSION_ID_LENGTH {
            return Err(BindError::SessionIdTooLong);
        }
        if host_key_blob.len() > MAXIMUM_HOST_KEY_LENGTH {
            return Err(BindError::HostKeyTooLong);
        }
        let host_key = HostKey::parse(host_key_blob).map_err(BindError::HostKey)?;
        host_key
            .verify(session_id, signature)
            .map_err(|_| BindError::Signature)?;
        for bind in &self.binds {
            if !bind.forwarded {
                return Err(BindError::AfterAuthentication);
            }
            if bind.session_id() == session_id {
                if bind.host_key() == host_key.blob() {
                    return Ok((BindOutcome::AlreadyRecorded, host_key));
                }
                return Err(BindError::OtherHostKey);
            }
        }
        if self.binds.len() >= MAXIMUM_SESSION_BINDS {
            return Err(BindError::TooMany);
        }
        self.binds
            .push(SessionBind::new(session_id, host_key.blob(), forwarded)?);
        Ok((BindOutcome::Recorded, host_key))
    }
}
