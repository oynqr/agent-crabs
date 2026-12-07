use std::env;
use std::fmt;
use std::fs::{self, Permissions};
use std::io;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixListener;
use std::path::Path;

use listenfd::ListenFd;

pub(crate) const AGENT_SOCKET_NAME: &str = "agent";
pub(crate) const PROMPT_SOCKET_NAME: &str = "prompt";
pub(crate) const NAMES_VARIABLE: &str = "LISTEN_FDNAMES";
pub(crate) const PID_VARIABLE: &str = "LISTEN_PID";
const NAME_SEPARATOR: char = ':';
const PRIVATE_SOCKET_MODE: u32 = 0o600;

#[derive(Debug)]
pub(crate) enum ActivationError {
    NoSockets,
    NoNames,
    OtherProcess,
    Names(String),
    MissingSocket(&'static str),
    Io(io::Error),
}

impl fmt::Display for ActivationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoSockets => write!(
                formatter,
                "systemd didn't pass any sockets. Specify --agent-socket and --prompt-socket."
            ),
            Self::NoNames => write!(
                formatter,
                "systemd didn't pass socket names in {NAMES_VARIABLE}."
            ),
            Self::OtherProcess => write!(
                formatter,
                "The sockets in {PID_VARIABLE} belong to another process."
            ),
            Self::Names(names) => write!(
                formatter,
                "The sockets must have the names \"{AGENT_SOCKET_NAME}\" and \"{PROMPT_SOCKET_NAME}\", not \"{names}\"."
            ),
            Self::MissingSocket(name) => {
                write!(formatter, "systemd didn't pass the \"{name}\" socket.")
            }
            Self::Io(error) => write!(
                formatter,
                "Can't use a socket: {}.",
                crate::storage::reason(error)
            ),
        }
    }
}

impl std::error::Error for ActivationError {}

impl From<io::Error> for ActivationError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SocketIndices {
    pub agent: usize,
    pub prompt: usize,
}

pub(crate) fn socket_indices(names: &str) -> Result<SocketIndices, ActivationError> {
    let invalid = || ActivationError::Names(names.to_owned());
    let mut agent = None;
    let mut prompt = None;
    for (index, name) in names.split(NAME_SEPARATOR).enumerate() {
        let slot = match name {
            AGENT_SOCKET_NAME => &mut agent,
            PROMPT_SOCKET_NAME => &mut prompt,
            _ => return Err(invalid()),
        };
        if slot.replace(index).is_some() {
            return Err(invalid());
        }
    }
    Ok(SocketIndices {
        agent: agent.ok_or_else(invalid)?,
        prompt: prompt.ok_or_else(invalid)?,
    })
}

#[derive(Debug)]
pub struct Listeners {
    pub agent: UnixListener,
    pub prompt: UnixListener,
}

fn take(
    descriptors: &mut ListenFd,
    index: usize,
    name: &'static str,
) -> Result<UnixListener, ActivationError> {
    let listener = descriptors
        .take_unix_listener(index)?
        .ok_or(ActivationError::MissingSocket(name))?;
    listener.set_nonblocking(false)?;
    Ok(listener)
}

pub(crate) fn from_environment() -> Result<Listeners, ActivationError> {
    let pid = env::var(PID_VARIABLE).map_err(|_| ActivationError::NoSockets)?;
    if pid.parse::<u32>().ok() != Some(std::process::id()) {
        return Err(ActivationError::OtherProcess);
    }
    let names = env::var(NAMES_VARIABLE).map_err(|_| ActivationError::NoNames)?;
    let indices = socket_indices(&names)?;
    let mut descriptors = ListenFd::from_env();
    if descriptors.len() != names.split(NAME_SEPARATOR).count() {
        return Err(ActivationError::Names(names));
    }
    Ok(Listeners {
        agent: take(&mut descriptors, indices.agent, AGENT_SOCKET_NAME)?,
        prompt: take(&mut descriptors, indices.prompt, PROMPT_SOCKET_NAME)?,
    })
}

fn bind_private(path: &Path) -> io::Result<UnixListener> {
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, Permissions::from_mode(PRIVATE_SOCKET_MODE))?;
    Ok(listener)
}

pub fn bind(agent: &Path, prompt: &Path) -> io::Result<Listeners> {
    Ok(Listeners {
        agent: bind_private(agent)?,
        prompt: bind_private(prompt)?,
    })
}
