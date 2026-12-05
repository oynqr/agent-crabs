use std::env;
use std::fmt::Write as _;
use std::io::{self, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use zeroize::Zeroizing;

use crate::agent::message::{EXTENSION, LENGTH_PREFIX_LENGTH, SUCCESS, read_message};
use crate::keyfile::is_hidden;
use crate::manage::{
    self, KeyList, LIST_EXTENSION, Outcome, SALT_EXPORT_EXTENSION, SALT_GENERATE_EXTENSION,
    SALT_IMPORT_EXTENSION, STATUS_EXTENSION, Status,
};
use crate::wire::{Reader, Writer as _};

pub const AGENT_SOCKET_VARIABLE: &str = "SSH_AUTH_SOCK";
pub const FORGET_EXTENSION: &str = "forget@agent-crabs";
pub const FORGET_TERMINAL: u8 = 0;
pub const FORGET_ALL: u8 = 1;
const REPLY_TIMEOUT: Duration = Duration::from_secs(10);
const MAXIMUM_SALT_TEXT_LENGTH: usize = 1024;
const SALT_REQUEST_CAPACITY: usize = MAXIMUM_SALT_TEXT_LENGTH + 64;
const NOT_PERMITTED: &str = "the agent refused the request: the agent is locked, the connection is bound to an SSH session, or the user may not manage the agent";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientOptions {
    pub socket: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaltCommand {
    Export,
    Import,
    Generate,
}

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

fn connect(socket: Option<&Path>) -> io::Result<UnixStream> {
    let socket = socket
        .map(Path::to_path_buf)
        .or_else(|| env::var_os(AGENT_SOCKET_VARIABLE).map(PathBuf::from))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("give --socket or set {AGENT_SOCKET_VARIABLE}"),
            )
        })?;
    let stream = UnixStream::connect(&socket)?;
    stream.set_read_timeout(Some(REPLY_TIMEOUT))?;
    stream.set_write_timeout(Some(REPLY_TIMEOUT))?;
    Ok(stream)
}

pub fn management_request(name: &str, contents: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut frame = Zeroizing::new(Vec::with_capacity(
        LENGTH_PREFIX_LENGTH + 1 + LENGTH_PREFIX_LENGTH + name.len() + contents.len(),
    ));
    frame.put_u32(0);
    frame.put_u8(EXTENSION);
    frame.put_str(name);
    frame.extend_from_slice(contents);
    let length = u32::try_from(frame.len() - LENGTH_PREFIX_LENGTH)
        .expect("a management request is shorter than 4 GiB");
    frame[..LENGTH_PREFIX_LENGTH].copy_from_slice(&length.to_be_bytes());
    frame
}

pub fn call(socket: Option<&Path>, name: &str, contents: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut stream = connect(socket)?;
    stream.write_all(&management_request(name, contents))?;
    let reply = read_message(&mut stream)?.ok_or(io::ErrorKind::UnexpectedEof)?;
    match reply.split_first() {
        Some((&SUCCESS, contents)) => match manage::parse_reply(contents) {
            Ok(Outcome::Done(payload)) => Ok(Zeroizing::new(payload.to_vec())),
            Ok(Outcome::Refused(reason)) => Err(io::Error::other(reason.to_owned())),
            Err(error) => Err(io::Error::new(io::ErrorKind::InvalidData, error.0)),
        },
        _ => Err(io::Error::other(NOT_PERMITTED)),
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

pub fn printable(text: &str) -> String {
    let mut shown = String::with_capacity(text.len());
    for character in text.chars() {
        if is_hidden(character) {
            shown.extend(character.escape_unicode());
        } else {
            shown.push(character);
        }
    }
    shown
}

pub fn format_list(list: &KeyList) -> String {
    let mut text = String::new();
    for key in &list.keys {
        let _ = writeln!(text, "{}", printable(&key.line));
        let _ = write!(text, "  {} key", key.source.name());
        if !key.labels.is_empty() {
            let labels: Vec<String> = key.labels.iter().map(|label| printable(label)).collect();
            let _ = write!(text, ", security keys: {}", labels.join(", "));
        }
        if key.hidden {
            text.push_str(", removed with ssh-add until the agent starts again");
        }
        text.push('\n');
    }
    if list.keys.is_empty() {
        text.push_str("The agent has no keys.\n");
    }
    for problem in &list.problems {
        let _ = writeln!(text, "problem: {}", printable(problem));
    }
    text
}

pub fn format_status(status: &Status) -> String {
    let mut text = String::new();
    let state = if status.locked { "locked" } else { "unlocked" };
    let _ = writeln!(text, "agent: {state}");
    let _ = writeln!(
        text,
        "keys: {} ({} removed with ssh-add)",
        status.keys, status.hidden
    );
    let _ = writeln!(text, "tickets: {}", status.tickets);
    let _ = write!(text, "salt secret: {}", status.salt.name());
    if let Some(id) = &status.salt_id {
        let backup = if status.salt_exported {
            "a backup was exported"
        } else {
            "no backup was exported"
        };
        let _ = write!(text, ", id {}, {backup}", hex(id));
    }
    text.push('\n');
    text
}

pub fn list(options: &ClientOptions, output: &mut impl Write) -> io::Result<()> {
    let payload = call(options.socket.as_deref(), LIST_EXTENSION, &[])?;
    let list = manage::decode_list(&payload)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.0))?;
    output.write_all(format_list(&list).as_bytes())
}

pub fn status(options: &ClientOptions, output: &mut impl Write) -> io::Result<()> {
    let payload = call(options.socket.as_deref(), STATUS_EXTENSION, &[])?;
    let status = manage::decode_status(&payload)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.0))?;
    output.write_all(format_status(&status).as_bytes())
}

pub fn read_salt_text(input: &mut impl io::Read) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut buffer = Zeroizing::new([0; MAXIMUM_SALT_TEXT_LENGTH]);
    let mut filled = 0;
    loop {
        if filled == buffer.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the salt secret text is too long",
            ));
        }
        match input.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(count) => filled += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    let mut contents = Zeroizing::new(Vec::with_capacity(SALT_REQUEST_CAPACITY));
    contents.put_string(&buffer[..filled]);
    Ok(contents)
}

pub fn salt_secret(
    options: &ClientOptions,
    command: SaltCommand,
    input: &mut impl io::Read,
    output: &mut impl Write,
) -> io::Result<()> {
    let socket = options.socket.as_deref();
    let payload = match command {
        SaltCommand::Export => call(socket, SALT_EXPORT_EXTENSION, &[])?,
        SaltCommand::Import => call(socket, SALT_IMPORT_EXTENSION, &read_salt_text(input)?)?,
        SaltCommand::Generate => call(socket, SALT_GENERATE_EXTENSION, &[])?,
    };
    let mut reader = Reader::new(&payload);
    let text = reader
        .str()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.0))?;
    output.write_all(text.as_bytes())?;
    output.write_all(b"\n")
}

pub fn forget(options: &ForgetOptions) -> io::Result<()> {
    let mut stream = connect(options.socket.as_deref())?;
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
