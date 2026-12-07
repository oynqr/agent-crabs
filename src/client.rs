use std::env;
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt as _;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::builder::RangedU64ValueParser;
use clap::{Args, Subcommand, ValueHint};
use zeroize::Zeroizing;

use crate::agent::message::{EXTENSION, LENGTH_PREFIX_LENGTH, SUCCESS, read_message};
use crate::broker;
use crate::key::PublicKey;
use crate::keyfile::MAXIMUM_WRAPS;
use crate::manage::{
    self, CERTIFY_EXTENSION, DELETE_EXTENSION, ENROLL_EXTENSION, EXPORT_EXTENSION, EnrollRequest,
    FORGET_ALL, FORGET_EXTENSION, FORGET_TERMINAL, IMPORT_EXTENSION, KEYGEN_EXTENSION,
    KeyAlgorithm, KeyList, KeygenRequest, LIST_EXTENSION, Outcome, SALT_EXPORT_EXTENSION,
    SALT_GENERATE_EXTENSION, SALT_IMPORT_EXTENSION, STATUS_EXTENSION, Status, UNCERTIFY_EXTENSION,
    UNENROLL_EXTENSION, UnenrollRequest,
};
use crate::storage::reason;
use crate::text::is_hidden;
use crate::wire::{Reader, Writer as _};

pub(crate) const AGENT_SOCKET_VARIABLE: &str = "SSH_AUTH_SOCK";
const REPLY_TIMEOUT: Duration = Duration::from_secs(10);
const KEYGEN_REPLY_TIMEOUT: Duration = Duration::from_secs(3600);
const MAXIMUM_PRIVATE_KEY_LENGTH: usize = 64 * 1024;
const EXPORT_FILE_MODE: u32 = 0o600;
const USER_VARIABLE: &str = "USER";
const HOSTNAME_PATH: &str = "/proc/sys/kernel/hostname";
const UNKNOWN_USER: &str = "user";
const UNKNOWN_HOST: &str = "localhost";
const GIT_NAMESPACE: &str = "git";
const MAXIMUM_SALT_TEXT_LENGTH: usize = 1024;
const SALT_REQUEST_CAPACITY: usize = MAXIMUM_SALT_TEXT_LENGTH + 64;
const NO_ANSWER: &str = "The agent didn't answer in time.";
const CONNECTION_CLOSED: &str = "The agent closed the connection before it answered.";
const EXCHANGE_FAILED: &str = "Can't communicate with the agent";
const NOT_PERMITTED: &str = "The agent rejected the request. The agent might be locked, the connection might be forwarded through SSH, you might not be allowed to manage the agent, or the agent might be older than this command. To check if the agent is locked, run agent-crabs status.";

const SOCKET_HELP: &str = "Use the agent socket at this path. The default is the value of \
                           SSH_AUTH_SOCK. As root, set this option to the socket of the user.";
const FINGERPRINT_HELP: &str = "The fingerprint of the key.";
const DEFAULT_MINIMUM_DEVICES: &str = "1";

fn devices() -> RangedU64ValueParser<u32> {
    RangedU64ValueParser::<u32>::new().range(1..=u64::try_from(MAXIMUM_WRAPS).unwrap_or(u64::MAX))
}

fn user_socket(name: &str) -> Result<PathBuf, String> {
    broker::user_socket(name, broker::AGENT_SOCKET_FILE_NAME).ok_or_else(|| {
        "the user name can't be empty, \".\", or \"..\", and it can't contain \"/\".".to_owned()
    })
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct ClientOptions {
    #[arg(
        long,
        value_name = "path",
        value_hint = ValueHint::AnyPath,
        allow_hyphen_values = true,
        help = SOCKET_HELP
    )]
    pub socket: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum SaltCommand {
    #[command(about = "Print the salt secret as text.")]
    Export(ClientOptions),
    #[command(
        about = "Read a salt secret from the standard input and use it.",
        long_about = "Read a salt secret from the standard input and use it. The command works \
                      only if no key uses the current salt secret."
    )]
    Import(ClientOptions),
    #[command(
        about = "Generate a new salt secret.",
        long_about = "Generate a new salt secret. The command works only if no key uses the \
                      current salt secret. If the salt secret is missing, the command works \
                      only if no key file exists."
    )]
    Generate(ClientOptions),
}

#[derive(Debug, Clone, PartialEq, Eq, Args)]
pub struct NewKeyOptions {
    #[arg(
        short = 'o',
        long,
        value_name = "path",
        allow_hyphen_values = true,
        value_hint = ValueHint::FilePath,
        help = "Write the public key to this new file. The default is the standard output. If the \
                command can't write the file, it prints the key."
    )]
    pub output: Option<PathBuf>,
    #[arg(
        long,
        value_name = "path",
        value_hint = ValueHint::FilePath,
        allow_hyphen_values = true,
        help = "Add a line for the key to this allowed signers file for git. The comment of the \
                key is the principal. It can't contain spaces, commas, quotation marks, *, ?, or \
                !, and can't start with #."
    )]
    pub allowed_signers: Option<PathBuf>,
    #[arg(
        long = "min-devices",
        value_name = "number",
        value_parser = devices(),
        default_value = DEFAULT_MINIMUM_DEVICES,
        help = "Create the key only if at least this number of security keys is connected."
    )]
    pub(crate) minimum_devices: u32,
    #[arg(
        long,
        help = "Ask for the PIN or the fingerprint at each use of the key."
    )]
    pub(crate) user_verification: bool,
    #[command(flatten)]
    pub client: ClientOptions,
}

impl Default for NewKeyOptions {
    fn default() -> Self {
        Self {
            output: None,
            allowed_signers: None,
            minimum_devices: 1,
            user_verification: false,
            client: ClientOptions::default(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct KeygenOptions {
    #[arg(
        short = 'C',
        long,
        value_name = "text",
        allow_hyphen_values = true,
        help = "Set the comment of the key. The default is <user>@<host>."
    )]
    pub comment: Option<String>,
    #[arg(
        short = 't',
        long = "type",
        value_name = "type",
        value_enum,
        default_value_t = KeyAlgorithm::MlDsa44Ed25519,
        help = "Set the type of the key."
    )]
    pub(crate) algorithm: KeyAlgorithm,
    #[command(flatten)]
    pub key: NewKeyOptions,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct ImportOptions {
    #[arg(
        value_name = "path",
        value_hint = ValueHint::FilePath,
        help = "The OpenSSH private key file."
    )]
    pub path: PathBuf,
    #[arg(
        short = 'C',
        long,
        value_name = "text",
        allow_hyphen_values = true,
        help = "Set the comment of the key. The default is the comment in the file. If you use \
                --allowed-signers, also specify this option."
    )]
    pub comment: Option<String>,
    #[command(flatten)]
    pub key: NewKeyOptions,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct EnrollOptions {
    #[arg(value_name = "key", help = FINGERPRINT_HELP)]
    pub key: String,
    #[arg(
        long,
        help = "Ask for the PIN or the fingerprint at each use of the key with the new security \
                key."
    )]
    pub(crate) user_verification: bool,
    #[command(flatten)]
    pub client: ClientOptions,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct UnenrollOptions {
    #[arg(value_name = "key", help = FINGERPRINT_HELP)]
    pub key: String,
    #[arg(
        value_name = "security key",
        help = "The name of the security key, or its number in the output of the list command."
    )]
    pub(crate) security_key: String,
    #[command(flatten)]
    pub client: ClientOptions,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct KeyOptions {
    #[arg(value_name = "key", help = FINGERPRINT_HELP)]
    pub key: String,
    #[command(flatten)]
    pub client: ClientOptions,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct ExportOptions {
    #[arg(value_name = "key", help = FINGERPRINT_HELP)]
    pub key: String,
    #[arg(
        short = 'o',
        long,
        value_name = "path",
        allow_hyphen_values = true,
        value_hint = ValueHint::FilePath,
        help = "Write the key file to this new file. The default is the standard output."
    )]
    pub output: Option<PathBuf>,
    #[command(flatten)]
    pub client: ClientOptions,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct CertifyOptions {
    #[arg(
        value_name = "path",
        value_hint = ValueHint::FilePath,
        help = "The OpenSSH user certificate file."
    )]
    pub path: PathBuf,
    #[command(flatten)]
    pub client: ClientOptions,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct ForgetOptions {
    #[arg(long, help = "End all tickets.")]
    pub all: bool,
    #[arg(
        long,
        value_name = "name",
        value_parser = user_socket,
        value_hint = ValueHint::Username,
        conflicts_with = "socket",
        help = "Use the agent of this user. As root, use this option instead of --socket."
    )]
    pub user: Option<PathBuf>,
    #[command(flatten)]
    pub client: ClientOptions,
}

pub(crate) fn forget_message(all: bool) -> Vec<u8> {
    let mut message = vec![EXTENSION];
    message.put_str(FORGET_EXTENSION);
    message.put_u8(if all { FORGET_ALL } else { FORGET_TERMINAL });
    message
}

pub(crate) fn forget_request(all: bool) -> Vec<u8> {
    let message = forget_message(all);
    let mut frame = Vec::with_capacity(LENGTH_PREFIX_LENGTH + message.len());
    frame.put_u32(u32::try_from(message.len()).expect("the forget request is short"));
    frame.extend_from_slice(&message);
    frame
}

fn explain(error: &io::Error, action: &str) -> io::Error {
    io::Error::new(error.kind(), format!("{action}: {}.", reason(error)))
}

fn exchange_error(error: &io::Error) -> io::Error {
    match error.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => {
            io::Error::new(error.kind(), NO_ANSWER)
        }
        io::ErrorKind::UnexpectedEof => io::Error::new(error.kind(), CONNECTION_CLOSED),
        _ => explain(error, EXCHANGE_FAILED),
    }
}

fn connect(socket: Option<&Path>) -> io::Result<UnixStream> {
    connect_waiting(socket, REPLY_TIMEOUT)
}

fn connect_waiting(socket: Option<&Path>, timeout: Duration) -> io::Result<UnixStream> {
    let socket = socket
        .map(Path::to_path_buf)
        .or_else(|| env::var_os(AGENT_SOCKET_VARIABLE).map(PathBuf::from))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "Can't find the agent socket. Specify --socket or set {AGENT_SOCKET_VARIABLE}."
                ),
            )
        })?;
    let stream = UnixStream::connect(&socket).map_err(|error| {
        explain(
            &error,
            &format!("Can't connect to the agent at {}", socket.display()),
        )
    })?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(REPLY_TIMEOUT))?;
    Ok(stream)
}

pub(crate) fn management_request(name: &str, contents: &[u8]) -> Zeroizing<Vec<u8>> {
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
    call_waiting(socket, name, contents, REPLY_TIMEOUT)
}

fn call_waiting(
    socket: Option<&Path>,
    name: &str,
    contents: &[u8],
    timeout: Duration,
) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut stream = connect_waiting(socket, timeout)?;
    stream
        .write_all(&management_request(name, contents))
        .map_err(|error| exchange_error(&error))?;
    let reply = read_message(&mut stream)
        .and_then(|reply| reply.ok_or_else(|| io::ErrorKind::UnexpectedEof.into()))
        .map_err(|error| exchange_error(&error))?;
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

pub(crate) fn printable(text: &str) -> String {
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

pub(crate) fn format_list(list: &KeyList) -> String {
    let mut text = String::new();
    for key in &list.keys {
        let _ = writeln!(text, "{}", printable(&key.line));
        let _ = write!(text, "  {} key", key.source.name());
        if !key.labels.is_empty() {
            let labels: Vec<String> = key.labels.iter().map(|label| printable(label)).collect();
            let _ = write!(text, ", security keys: {}", labels.join(", "));
        }
        if key.hidden {
            text.push_str(", hidden with ssh-add until the agent restarts");
        }
        text.push('\n');
        if let Ok((public_key, _)) = PublicKey::from_openssh_line(&key.line) {
            let _ = writeln!(text, "  fingerprint: {}", public_key.fingerprint());
        }
        for (position, label) in key.labels.iter().enumerate() {
            let _ = writeln!(
                text,
                "  security key {}: {}",
                position + 1,
                printable(label)
            );
        }
    }
    if list.keys.is_empty() {
        text.push_str("The agent has no keys.\n");
    }
    for problem in &list.problems {
        let _ = writeln!(text, "problem: {}", printable(problem));
    }
    text
}

pub(crate) fn format_status(status: &Status) -> String {
    let mut text = String::new();
    let state = if status.locked { "locked" } else { "unlocked" };
    let _ = writeln!(text, "agent: {state}");
    let _ = writeln!(
        text,
        "keys: {} ({} hidden with ssh-add)",
        status.keys, status.hidden
    );
    let _ = writeln!(text, "tickets: {}", status.tickets);
    let _ = write!(text, "salt secret: {}", status.salt.name());
    if let Some(id) = &status.salt_id {
        let backup = if status.salt_exported {
            "backup exported"
        } else {
            "no backup exported"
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

pub(crate) fn read_salt_text(input: &mut impl io::Read) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut buffer = Zeroizing::new([0; MAXIMUM_SALT_TEXT_LENGTH]);
    let mut filled = 0;
    loop {
        if filled == buffer.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "The text of the salt secret is longer than {MAXIMUM_SALT_TEXT_LENGTH} bytes."
                ),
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
    command: &SaltCommand,
    input: &mut impl io::Read,
    output: &mut impl Write,
) -> io::Result<()> {
    let payload = match command {
        SaltCommand::Export(options) => {
            call(options.socket.as_deref(), SALT_EXPORT_EXTENSION, &[])?
        }
        SaltCommand::Import(options) => call(
            options.socket.as_deref(),
            SALT_IMPORT_EXTENSION,
            &read_salt_text(input)?,
        )?,
        SaltCommand::Generate(options) => {
            call(options.socket.as_deref(), SALT_GENERATE_EXTENSION, &[])?
        }
    };
    let mut reader = Reader::new(&payload);
    let text = reader
        .str()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.0))?;
    output.write_all(text.as_bytes())?;
    output.write_all(b"\n")
}

pub(crate) fn default_comment() -> String {
    let user = env::var(USER_VARIABLE)
        .ok()
        .filter(|user| !user.is_empty())
        .unwrap_or_else(|| UNKNOWN_USER.into());
    let host = fs::read_to_string(HOSTNAME_PATH)
        .ok()
        .map(|host| host.trim().to_owned())
        .filter(|host| !host.is_empty())
        .unwrap_or_else(|| UNKNOWN_HOST.into());
    format!("{user}@{host}")
}

const PRINCIPAL_SPECIAL_CHARACTERS: [char; 5] = [',', '"', '*', '?', '!'];

fn is_principal(text: &str) -> bool {
    !text.is_empty()
        && !text.starts_with('#')
        && !text.chars().any(|character| {
            character.is_whitespace()
                || PRINCIPAL_SPECIAL_CHARACTERS.contains(&character)
                || is_hidden(character)
        })
}

pub(crate) fn allowed_signers_line(principal: &str, public_key_line: &str) -> Option<String> {
    let mut fields = public_key_line.split(' ');
    let algorithm = fields.next().filter(|field| !field.is_empty())?;
    let key = fields.next().filter(|field| !field.is_empty())?;
    Some(format!(
        "{principal} namespaces=\"{GIT_NAMESPACE}\" {algorithm} {key}\n"
    ))
}

fn check_outputs(options: &NewKeyOptions, principal: &str) -> io::Result<()> {
    if options.allowed_signers.is_some() && !is_principal(principal) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "With --allowed-signers, the comment must be a valid principal. It can't contain spaces, commas, quotation marks, *, ?, or !, and can't start with #.",
        ));
    }
    if let Some(path) = &options.output
        && path.symlink_metadata().is_ok()
    {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "The file {} already exists. Specify a path that doesn't exist.",
                path.display()
            ),
        ));
    }
    Ok(())
}

fn write_made(
    options: &NewKeyOptions,
    principal: &str,
    payload: &[u8],
    output: &mut impl Write,
    notes: &mut impl Write,
) -> io::Result<()> {
    let made = manage::decode_made(payload)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.0))?;
    for note in &made.notes {
        writeln!(notes, "note: {}", printable(note))?;
    }
    let line = printable(&made.line);
    let mut failure = None;
    match &options.output {
        Some(path) => {
            if let Err(error) = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)
                .and_then(|mut file| file.write_all(format!("{line}\n").as_bytes()))
            {
                writeln!(output, "{line}")?;
                failure = Some(io::Error::new(
                    error.kind(),
                    format!(
                        "The agent stored the key, but the command can't write the file {}: {}. The command printed the public key instead.",
                        path.display(),
                        reason(&error)
                    ),
                ));
            }
        }
        None => writeln!(output, "{line}")?,
    }
    if let Some(path) = &options.allowed_signers {
        let entry = allowed_signers_line(principal, &line).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "The agent returned a public key that isn't valid.",
            )
        })?;
        OpenOptions::new()
            .append(true)
            .create(true)
            .open(path)?
            .write_all(entry.as_bytes())?;
    }
    failure.map_or(Ok(()), Err)
}

fn keygen_request(options: &NewKeyOptions, comment: String) -> KeygenRequest {
    KeygenRequest {
        comment,
        minimum_devices: options.minimum_devices,
        user_verification: options.user_verification,
    }
}

pub fn keygen(
    options: &KeygenOptions,
    output: &mut impl Write,
    notes: &mut impl Write,
) -> io::Result<()> {
    let comment = options.comment.clone().unwrap_or_else(default_comment);
    check_outputs(&options.key, &comment)?;
    let request = manage::encode_keygen(
        &keygen_request(&options.key, comment.clone()),
        options.algorithm,
    );
    let payload = call_waiting(
        options.key.client.socket.as_deref(),
        KEYGEN_EXTENSION,
        &request,
        KEYGEN_REPLY_TIMEOUT,
    )?;
    write_made(&options.key, &comment, &payload, output, notes)
}

pub(crate) fn read_private_key(input: &mut impl io::Read) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut buffer = Zeroizing::new(vec![0; MAXIMUM_PRIVATE_KEY_LENGTH + 1]);
    let mut filled = 0;
    loop {
        if filled == buffer.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("The private key file is larger than {MAXIMUM_PRIVATE_KEY_LENGTH} bytes."),
            ));
        }
        match input.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(count) => filled += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    buffer.truncate(filled);
    Ok(buffer)
}

pub(crate) fn import(
    options: &ImportOptions,
    output: &mut impl Write,
    notes: &mut impl Write,
) -> io::Result<()> {
    let source = options.path.as_path();
    let comment = options.comment.clone().unwrap_or_default();
    if options.key.allowed_signers.is_some() && comment.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "With --allowed-signers, you must also specify the principal with --comment.",
        ));
    }
    check_outputs(&options.key, &comment)?;
    let mut file = File::open(source).map_err(|error| {
        explain(
            &error,
            &format!("Can't read the private key file {}", source.display()),
        )
    })?;
    let private_key = read_private_key(&mut file)?;
    let text = std::str::from_utf8(&private_key).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "The private key file isn't a text file.",
        )
    })?;
    let request = manage::encode_import(&keygen_request(&options.key, comment.clone()), text);
    let payload = call_waiting(
        options.key.client.socket.as_deref(),
        IMPORT_EXTENSION,
        &request,
        KEYGEN_REPLY_TIMEOUT,
    )?;
    write_made(&options.key, &comment, &payload, output, notes)?;
    writeln!(
        notes,
        "note: The agent stores the key in encrypted form. Delete the private key file {}.",
        printable(&source.display().to_string())
    )
}

pub(crate) fn enroll(options: &EnrollOptions, output: &mut impl Write) -> io::Result<()> {
    let request = manage::encode_enroll(&EnrollRequest {
        fingerprint: options.key.clone(),
        user_verification: options.user_verification,
    });
    let payload = call_waiting(
        options.client.socket.as_deref(),
        ENROLL_EXTENSION,
        &request,
        KEYGEN_REPLY_TIMEOUT,
    )?;
    let made = manage::decode_made(&payload)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.0))?;
    for note in &made.notes {
        writeln!(output, "{}", printable(note))?;
    }
    Ok(())
}

fn show_notes(payload: &[u8], output: &mut impl Write) -> io::Result<()> {
    let made = manage::decode_made(payload)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.0))?;
    for note in &made.notes {
        writeln!(output, "{}", printable(note))?;
    }
    Ok(())
}

pub(crate) fn unenroll(options: &UnenrollOptions, output: &mut impl Write) -> io::Result<()> {
    let request = manage::encode_unenroll(&UnenrollRequest {
        fingerprint: options.key.clone(),
        security_key: options.security_key.clone(),
    });
    let payload = call_waiting(
        options.client.socket.as_deref(),
        UNENROLL_EXTENSION,
        &request,
        KEYGEN_REPLY_TIMEOUT,
    )?;
    show_notes(&payload, output)
}

pub(crate) fn delete(options: &KeyOptions, output: &mut impl Write) -> io::Result<()> {
    let payload = call_waiting(
        options.client.socket.as_deref(),
        DELETE_EXTENSION,
        &manage::encode_fingerprint(&options.key),
        KEYGEN_REPLY_TIMEOUT,
    )?;
    show_notes(&payload, output)
}

const MAXIMUM_CERTIFICATE_FILE_LENGTH: u64 = 64 * 1024;

fn read_certificate(path: &Path) -> io::Result<String> {
    let action = format!("Can't read the certificate file {}", path.display());
    let file = File::open(path).map_err(|error| explain(&error, &action))?;
    let mut text = String::new();
    io::Read::read_to_string(
        &mut io::Read::take(file, MAXIMUM_CERTIFICATE_FILE_LENGTH + 1),
        &mut text,
    )
    .map_err(|error| explain(&error, &action))?;
    if text.len() as u64 > MAXIMUM_CERTIFICATE_FILE_LENGTH {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("The certificate file is larger than {MAXIMUM_CERTIFICATE_FILE_LENGTH} bytes."),
        ));
    }
    Ok(text)
}

pub fn certify(options: &CertifyOptions, output: &mut impl Write) -> io::Result<()> {
    let text = read_certificate(&options.path)?;
    let payload = call(
        options.client.socket.as_deref(),
        CERTIFY_EXTENSION,
        &manage::encode_text(&text),
    )?;
    show_notes(&payload, output)
}

pub fn uncertify(options: &KeyOptions, output: &mut impl Write) -> io::Result<()> {
    let payload = call(
        options.client.socket.as_deref(),
        UNCERTIFY_EXTENSION,
        &manage::encode_fingerprint(&options.key),
    )?;
    show_notes(&payload, output)
}

fn is_armored_text(text: &str) -> bool {
    text.chars()
        .all(|character| character == '\n' || character.is_ascii_graphic() || character == ' ')
}

pub fn export(options: &ExportOptions, output: &mut impl Write) -> io::Result<()> {
    if let Some(path) = &options.output
        && path.symlink_metadata().is_ok()
    {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "The file {} already exists. Specify a path that doesn't exist.",
                path.display()
            ),
        ));
    }
    let payload = call_waiting(
        options.client.socket.as_deref(),
        EXPORT_EXTENSION,
        &manage::encode_fingerprint(&options.key),
        KEYGEN_REPLY_TIMEOUT,
    )?;
    let text = manage::decode_text(&payload)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.0))?;
    if !is_armored_text(&text) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "The key file from the agent isn't text.",
        ));
    }
    match &options.output {
        Some(path) => {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(EXPORT_FILE_MODE)
                .open(path)
                .map_err(|error| {
                    explain(
                        &error,
                        &format!("Can't write the key file {}", path.display()),
                    )
                })?;
            write_or_remove(path, &mut file, text.as_bytes())
        }
        None => output.write_all(text.as_bytes()),
    }
}

fn write_or_remove(path: &Path, file: &mut impl Write, text: &[u8]) -> io::Result<()> {
    file.write_all(text).inspect_err(|_| {
        drop(fs::remove_file(path));
    })
}

pub(crate) fn forget(options: &ForgetOptions) -> io::Result<()> {
    let socket = options.user.as_deref().or(options.client.socket.as_deref());
    let mut stream = connect(socket)?;
    stream.write_all(&forget_request(options.all))?;
    let reply = read_message(&mut stream)?.ok_or(io::ErrorKind::UnexpectedEof)?;
    if reply.first() == Some(&SUCCESS) {
        Ok(())
    } else {
        Err(io::Error::other(
            "The agent rejected the request to end the tickets.",
        ))
    }
}

#[cfg(test)]
mod tests;
