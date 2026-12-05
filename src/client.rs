use std::env;
use std::io::{self, Write as _};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

use crate::agent::message::{EXTENSION, LENGTH_PREFIX_LENGTH, SUCCESS, read_message};
use crate::wire::Writer as _;

pub const AGENT_SOCKET_VARIABLE: &str = "SSH_AUTH_SOCK";
pub const FORGET_EXTENSION: &str = "forget@agent-crabs";
pub const FORGET_TERMINAL: u8 = 0;
pub const FORGET_ALL: u8 = 1;
const REPLY_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ForgetOptions {
    pub socket: Option<PathBuf>,
    pub all: bool,
}

pub fn forget_message(all: bool) -> Vec<u8> {
    let mut message = vec![EXTENSION];
    message.put_str(FORGET_EXTENSION);
    message.put_u8(if all { FORGET_ALL } else { FORGET_TERMINAL });
    message
}

pub fn forget_request(all: bool) -> Vec<u8> {
    let message = forget_message(all);
    let mut frame = Vec::with_capacity(LENGTH_PREFIX_LENGTH + message.len());
    frame.put_u32(u32::try_from(message.len()).expect("the forget request is short"));
    frame.extend_from_slice(&message);
    frame
}

pub fn forget(options: &ForgetOptions) -> io::Result<()> {
    let socket = options
        .socket
        .clone()
        .or_else(|| env::var_os(AGENT_SOCKET_VARIABLE).map(PathBuf::from))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("give --socket or set {AGENT_SOCKET_VARIABLE}"),
            )
        })?;
    let mut stream = UnixStream::connect(&socket)?;
    stream.set_read_timeout(Some(REPLY_TIMEOUT))?;
    stream.set_write_timeout(Some(REPLY_TIMEOUT))?;
    stream.write_all(&forget_request(options.all))?;
    let reply = read_message(&mut stream)?.ok_or(io::ErrorKind::UnexpectedEof)?;
    if reply.first() == Some(&SUCCESS) {
        Ok(())
    } else {
        Err(io::Error::other("the agent did not remove the tickets"))
    }
}

#[cfg(test)]
mod tests;
