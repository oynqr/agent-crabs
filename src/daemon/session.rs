use std::fmt;

use crate::hostkey::HostKey;
use crate::wire::{FormatError, Reader};

pub const MAXIMUM_SESSION_BINDS: usize = 16;
pub const MAXIMUM_SESSION_ID_LENGTH: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BindError {
    Format(FormatError),
    SessionIdTooLong,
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
    pub host_key: HostKey,
    pub session_id: Box<[u8]>,
    pub forwarded: bool,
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
        let host_key = HostKey::parse(host_key_blob).map_err(BindError::HostKey)?;
        host_key
            .verify(session_id, signature)
            .map_err(|_| BindError::Signature)?;
        for bind in &self.binds {
            if !bind.forwarded {
                return Err(BindError::AfterAuthentication);
            }
            if *bind.session_id == *session_id {
                if bind.host_key.blob() == host_key.blob() {
                    return Ok((BindOutcome::AlreadyRecorded, host_key));
                }
                return Err(BindError::OtherHostKey);
            }
        }
        if self.binds.len() >= MAXIMUM_SESSION_BINDS {
            return Err(BindError::TooMany);
        }
        self.binds.push(SessionBind {
            host_key: host_key.clone(),
            session_id: session_id.into(),
            forwarded,
        });
        Ok((BindOutcome::Recorded, host_key))
    }
}
