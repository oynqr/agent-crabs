use std::fmt;

use crate::hostkey::{Certificate, HostKey};
use crate::key::Fingerprint;
use crate::wire::{FormatError, Reader};

pub const MAXIMUM_SESSION_BINDS: usize = 16;
pub(crate) const MAXIMUM_SESSION_ID_LENGTH: usize = 128;
pub(crate) const MAXIMUM_HOST_KEY_LENGTH: usize = 32 * 1024;
pub(crate) const UNVERIFIED_HOST: &str = "a host that the agent didn't verify";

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
            Self::Format(error) => write!(formatter, "the session bind isn't valid: {error}"),
            Self::SessionIdTooLong => formatter.write_str("the session identifier is too long"),
            Self::HostKeyTooLong => formatter.write_str("the host key is too long"),
            Self::HostKey(error) => write!(formatter, "the host key isn't usable: {error}"),
            Self::Signature => formatter.write_str("the host key signature isn't valid"),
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
    fingerprint: Fingerprint,
    certificate: Option<Certificate>,
}

impl SessionBind {
    fn new(session_id: &[u8], host_key: &HostKey, forwarded: bool) -> Result<Self, BindError> {
        let fingerprint = host_key.fingerprint();
        let certificate = host_key.certificate().cloned();
        let host_key = host_key.blob();
        let session_id_length =
            u8::try_from(session_id.len()).map_err(|_| BindError::SessionIdTooLong)?;
        let mut record = Vec::with_capacity(session_id.len() + host_key.len());
        record.extend_from_slice(session_id);
        record.extend_from_slice(host_key);
        Ok(Self {
            record: record.into_boxed_slice(),
            session_id_length,
            forwarded,
            fingerprint,
            certificate,
        })
    }

    pub fn session_id(&self) -> &[u8] {
        &self.record[..usize::from(self.session_id_length)]
    }

    pub fn host_key(&self) -> &[u8] {
        &self.record[usize::from(self.session_id_length)..]
    }

    pub(crate) const fn forwarded(&self) -> bool {
        self.forwarded
    }

    pub const fn fingerprint(&self) -> Fingerprint {
        self.fingerprint
    }

    pub const fn certificate(&self) -> Option<&Certificate> {
        self.certificate.as_ref()
    }
}

fn forwarded_flag(contents: &[u8]) -> Option<bool> {
    let mut reader = Reader::new(contents);
    reader.string().ok()?;
    reader.string().ok()?;
    reader.string().ok()?;
    let forwarded = reader.u8().ok()? != 0;
    reader.finish().ok()?;
    Some(forwarded)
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
    unverified_hops: Vec<u8>,
}

impl Session {
    pub fn binds(&self) -> &[SessionBind] {
        &self.binds
    }

    pub(crate) const fn bind_attempted(&self) -> bool {
        self.bind_attempted
    }

    pub(crate) const fn bind_failed(&self) -> bool {
        self.bind_failed
    }

    pub(crate) const fn forwarding_seen(&self) -> bool {
        self.forwarding_seen
    }

    pub(crate) fn forwarding_chain(&self) -> Vec<String> {
        let mut chain = Vec::new();
        let mut unverified = self.unverified_hops.iter().peekable();
        for (position, bind) in self.binds.iter().filter(|bind| bind.forwarded).enumerate() {
            while unverified
                .next_if(|hop| usize::from(**hop) == position)
                .is_some()
            {
                chain.push(UNVERIFIED_HOST.to_owned());
            }
            chain.push(bind.fingerprint.to_string());
        }
        chain.extend(unverified.map(|_| UNVERIFIED_HOST.to_owned()));
        chain
    }

    fn record_failure(&mut self, contents: &[u8]) {
        self.bind_failed = true;
        if forwarded_flag(contents) == Some(false) {
            return;
        }
        self.forwarding_seen = true;
        let position = self.binds.iter().filter(|bind| bind.forwarded).count();
        let position = u8::try_from(position).unwrap_or(u8::MAX);
        if self.unverified_hops.last() != Some(&position)
            && self.unverified_hops.len() < MAXIMUM_SESSION_BINDS
        {
            self.unverified_hops.push(position);
        }
    }

    pub fn bind(&mut self, contents: &[u8]) -> Result<(BindOutcome, HostKey), BindError> {
        self.bind_attempted = true;
        let result = self.try_bind(contents);
        if result.is_err() {
            self.record_failure(contents);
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
            .push(SessionBind::new(session_id, &host_key, forwarded)?);
        Ok((BindOutcome::Recorded, host_key))
    }
}
