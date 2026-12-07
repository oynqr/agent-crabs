use std::ffi::OsString;
use std::io::{self, Write};
use std::path::PathBuf;

use clap::builder::{PossibleValuesParser, RangedU64ValueParser, TypedValueParser as _};
use clap::error::ErrorKind;
use clap::{
    Arg, ArgAction, Args, CommandFactory as _, FromArgMatches as _, Parser, Subcommand, ValueEnum,
    ValueHint,
};
use clap_complete::{Generator, Shell};
use clap_complete_nushell::Nushell;

use crate::broker::{self, BrokerOptions};
use crate::client::{
    self, ClientOptions, EnrollOptions, ForgetOptions, KeyCommandOptions, KeygenOptions,
    SaltCommand,
};
use crate::daemon::ticket::{MAXIMUM_TICKET_MINUTES, TicketOptions, TicketPurpose};
use crate::daemon::{self, DaemonOptions, log::Level};
use crate::dialog;
use crate::keyfile::MAXIMUM_WRAPS;
use crate::manage::KeyAlgorithm;

use crate::text::NAME;
pub(crate) const VERSION: &str = env!("CARGO_PKG_VERSION");
pub(crate) const HELP_WIDTH: usize = 79;
pub(crate) const MAXIMUM_WAIT_SECONDS: u64 = 3600;

const ABOUT: &str = "agent-crabs is an SSH agent that stores post-quantum SSH keys in encrypted \
                     form. To use a key, you touch a FIDO2 security key.";
const AFTER_HELP: &str = "\
<key> is the fingerprint of a key. Run the list command to display it.

Examples:
  Create a key and write its public key to a file:
    agent-crabs keygen -o ~/.ssh/id_mldsa.pub

  Print the key file of a key:
    agent-crabs export SHA256:...

  Export the salt secret of a user. Run the command as root, and replace <user>
  with the name of the user:
    sudo agent-crabs salt-secret export \\
      --socket /run/agent-crabs/<user>/agent.sock";
const TEMPLATE: &str = "{usage-heading} {usage}\n\n{about-with-newline}\n{all-args}{after-help}";
const USAGE: &str = "agent-crabs <command> [OPTIONS]";
const HELP: &str = "help";
const SOCKET_HELP: &str = "Use the agent socket at this path. The default is the value of \
                           SSH_AUTH_SOCK. As root, set this option to the socket of the user.";
const PROMPT_SOCKET_HELP: &str = "Connect to the prompt socket of the agent at this path. The \
                                  default is /run/agent-crabs/<user>/prompt.sock, where <user> is \
                                  the value of USER.";
const FINGERPRINT_HELP: &str = "The fingerprint of the key.";
const DEFAULT_MINIMUM_DEVICES: &str = "1";
const LOG_LEVELS: [&str; 5] = ["error", "warning", "notice", "info", "debug"];
const HELP_TOPICS: [&str; 14] = [
    "keygen",
    "import",
    "enroll",
    "unenroll",
    "delete",
    "export",
    "certify",
    "uncertify",
    "list",
    "status",
    "forget",
    "salt-secret",
    "completions",
    "version",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CompletionShell {
    Bash,
    Elvish,
    Fish,
    Nushell,
    Powershell,
    Zsh,
}

const BASH_WRONG_PREFIX: &str = "agent__subcmd__crabs__";
const BASH_RIGHT_PREFIX: &str = "agent__crabs__";

fn visible_command() -> clap::Command {
    let full = command();
    let visible: Vec<clap::Command> = full
        .get_subcommands()
        .filter(|subcommand| !subcommand.is_hide_set())
        .cloned()
        .collect();
    clap::Command::new(NAME)
        .disable_help_flag(true)
        .disable_version_flag(true)
        .disable_help_subcommand(true)
        .args(full.get_arguments().cloned())
        .subcommands(visible)
}

fn script(generator: impl Generator) -> Vec<u8> {
    let mut script = Vec::new();
    clap_complete::generate(generator, &mut visible_command(), NAME, &mut script);
    script
}

pub fn completion_script(shell: CompletionShell) -> Vec<u8> {
    match shell {
        CompletionShell::Bash => String::from_utf8_lossy(&script(Shell::Bash))
            .replace(BASH_WRONG_PREFIX, BASH_RIGHT_PREFIX)
            .into_bytes(),
        CompletionShell::Elvish => script(Shell::Elvish),
        CompletionShell::Fish => script(Shell::Fish),
        CompletionShell::Nushell => script(Nushell),
        CompletionShell::Powershell => script(Shell::PowerShell),
        CompletionShell::Zsh => script(Shell::Zsh),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Help(String),
    Version,
    Completions(CompletionShell),
    Daemon(DaemonOptions),
    Prompt(BrokerOptions),
    PromptWindow,
    Forget(ForgetOptions),
    Keygen(KeygenOptions),
    Import(PathBuf, KeygenOptions),
    Enroll(EnrollOptions),
    Unenroll(KeyCommandOptions),
    Delete(KeyCommandOptions),
    Export(KeyCommandOptions),
    Certify(KeyCommandOptions),
    Uncertify(KeyCommandOptions),
    List(ClientOptions),
    Status(ClientOptions),
    SaltSecret(SaltCommand, ClientOptions),
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
enum KeyType {
    #[default]
    #[value(name = "mldsa44-ed25519")]
    MlDsa44Ed25519,
    #[value(name = "mldsa87-p384")]
    MlDsa87P384,
}

fn ticket_purpose(text: &str) -> Result<TicketPurpose, String> {
    TicketPurpose::parse(text).ok_or_else(|| {
        format!(
            "\"{text}\" isn't a ticket purpose. Use userauth, userauth:<host key fingerprint>, sshsig, or sshsig:<namespace>."
        )
    })
}

fn log_level(name: &str) -> Result<Level, String> {
    Level::from_name(name).ok_or_else(|| format!("\"{name}\" isn't a log level."))
}

fn user_socket(name: &str) -> Result<PathBuf, String> {
    broker::user_socket(name, broker::AGENT_SOCKET_FILE_NAME).ok_or_else(|| {
        "the user name can't be empty, \".\", or \"..\", and it can't contain \"/\".".to_owned()
    })
}

fn devices() -> RangedU64ValueParser<u32> {
    RangedU64ValueParser::<u32>::new().range(1..=u64::try_from(MAXIMUM_WRAPS).unwrap_or(u64::MAX))
}

fn seconds() -> RangedU64ValueParser<u64> {
    RangedU64ValueParser::<u64>::new().range(0..=MAXIMUM_WAIT_SECONDS)
}

fn positive_seconds() -> RangedU64ValueParser<u64> {
    RangedU64ValueParser::<u64>::new().range(1..=MAXIMUM_WAIT_SECONDS)
}

fn minutes() -> RangedU64ValueParser<u64> {
    RangedU64ValueParser::<u64>::new().range(0..=MAXIMUM_TICKET_MINUTES)
}

#[derive(Debug, Args)]
struct Socket {
    #[arg(
        long,
        value_name = "path",
        value_hint = ValueHint::AnyPath,
        allow_hyphen_values = true,
        help = SOCKET_HELP
    )]
    socket: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct PromptSocket {
    #[arg(
        long,
        value_name = "path",
        value_hint = ValueHint::AnyPath,
        allow_hyphen_values = true,
        help = PROMPT_SOCKET_HELP
    )]
    socket: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct KeyFlags {
    #[arg(
        short = 'o',
        long,
        value_name = "path",
        allow_hyphen_values = true,
        value_hint = ValueHint::FilePath,
        help = "Write the public key to this new file. The default is the standard output. If the \
                command can't write the file, it prints the key."
    )]
    output: Option<PathBuf>,
    #[arg(
        long,
        value_name = "path",
        value_hint = ValueHint::FilePath,
        allow_hyphen_values = true,
        help = "Add a line for the key to this allowed signers file for git. The comment of the \
                key is the principal. It can't contain spaces, commas, quotation marks, *, ?, or \
                !, and can't start with #."
    )]
    allowed_signers: Option<PathBuf>,
    #[arg(
        long = "min-devices",
        value_name = "number",
        value_parser = devices(),
        default_value = DEFAULT_MINIMUM_DEVICES,
        help = "Create the key only if at least this number of security keys is connected."
    )]
    minimum_devices: u32,
    #[arg(
        long,
        help = "Ask for the PIN or the fingerprint at each use of the key."
    )]
    user_verification: bool,
    #[command(flatten)]
    socket: Socket,
}

#[derive(Debug, Args)]
struct Keygen {
    #[arg(
        short = 'C',
        long,
        value_name = "text",
        allow_hyphen_values = true,
        help = "Set the comment of the key. The default is <user>@<host>."
    )]
    comment: Option<String>,
    #[arg(
        short = 't',
        long = "type",
        value_name = "type",
        value_enum,
        default_value_t = KeyType::MlDsa44Ed25519,
        help = "Set the type of the key."
    )]
    key_type: KeyType,
    #[command(flatten)]
    flags: KeyFlags,
}

#[derive(Debug, Args)]
struct Import {
    #[arg(
        value_name = "path",
        value_hint = ValueHint::FilePath,
        help = "The OpenSSH private key file."
    )]
    path: PathBuf,
    #[arg(
        short = 'C',
        long,
        value_name = "text",
        allow_hyphen_values = true,
        help = "Set the comment of the key. The default is the comment in the file. If you use \
                --allowed-signers, also specify this option."
    )]
    comment: Option<String>,
    #[command(flatten)]
    flags: KeyFlags,
}

#[derive(Debug, Args)]
struct Enroll {
    #[arg(value_name = "key", help = FINGERPRINT_HELP)]
    key: String,
    #[arg(
        long,
        help = "Ask for the PIN or the fingerprint at each use of the key with the new security \
                key."
    )]
    user_verification: bool,
    #[command(flatten)]
    socket: Socket,
}

#[derive(Debug, Args)]
struct Unenroll {
    #[arg(value_name = "key", help = FINGERPRINT_HELP)]
    key: String,
    #[arg(
        value_name = "security key",
        help = "The name of the security key, or its number in the output of the list command."
    )]
    security_key: String,
    #[command(flatten)]
    socket: Socket,
}

#[derive(Debug, Args)]
struct Key {
    #[arg(value_name = "key", help = FINGERPRINT_HELP)]
    key: String,
    #[command(flatten)]
    socket: Socket,
}

#[derive(Debug, Args)]
struct Export {
    #[arg(value_name = "key", help = FINGERPRINT_HELP)]
    key: String,
    #[arg(
        short = 'o',
        long,
        value_name = "path",
        allow_hyphen_values = true,
        value_hint = ValueHint::FilePath,
        help = "Write the key file to this new file. The default is the standard output."
    )]
    output: Option<PathBuf>,
    #[command(flatten)]
    socket: Socket,
}

#[derive(Debug, Args)]
struct Certify {
    #[arg(
        value_name = "path",
        value_hint = ValueHint::FilePath,
        help = "The OpenSSH user certificate file."
    )]
    path: String,
    #[command(flatten)]
    socket: Socket,
}

#[derive(Debug, Args)]
struct Forget {
    #[arg(long, help = "End all tickets.")]
    all: bool,
    #[arg(
        long,
        value_name = "name",
        value_parser = user_socket,
        value_hint = ValueHint::Username,
        conflicts_with = "socket",
        help = "Use the agent of this user. As root, use this option instead of --socket."
    )]
    user: Option<PathBuf>,
    #[command(flatten)]
    socket: Socket,
}

#[derive(Debug, Subcommand)]
enum Salt {
    #[command(about = "Print the salt secret as text.")]
    Export(Socket),
    #[command(
        about = "Read a salt secret from the standard input and use it.",
        long_about = "Read a salt secret from the standard input and use it. The command works \
                      only if no key uses the current salt secret."
    )]
    Import(Socket),
    #[command(
        about = "Generate a new salt secret.",
        long_about = "Generate a new salt secret. The command works only if no key uses the \
                      current salt secret. If the salt secret is missing, the command works \
                      only if no key file exists."
    )]
    Generate(Socket),
}

#[derive(Debug, Args)]
struct Daemon {
    #[arg(long, value_name = "path", value_hint = ValueHint::FilePath, help = "Listen for agent connections on this socket.")]
    agent_socket: Option<PathBuf>,
    #[arg(long, value_name = "path", value_hint = ValueHint::FilePath, help = "Listen for the prompt service on this socket.")]
    prompt_socket: Option<PathBuf>,
    #[arg(long, value_name = "path", value_hint = ValueHint::DirPath, help = "Store keys and the salt secret in this directory.")]
    state_directory: Option<PathBuf>,
    #[arg(long, value_name = "seconds", value_parser = positive_seconds(), help = "Wait this number of seconds for a touch.")]
    touch_timeout: Option<u64>,
    #[arg(
        long,
        value_name = "seconds",
        value_parser = seconds(),
        help = "Wait this number of seconds for a security key to connect."
    )]
    device_wait: Option<u64>,
    #[arg(long, value_name = "minutes", value_parser = minutes(), help = "Keep a ticket for this number of minutes.")]
    ticket_minutes: Option<u64>,
    #[arg(
        long = "ticket-program",
        value_name = "path",
        help = "Allow tickets for this program. Repeat the option to allow more programs."
    )]
    ticket_programs: Vec<String>,
    #[arg(
        long = "ticket-purpose",
        value_name = "purpose",
        value_parser = ticket_purpose,
        help = "Allow tickets for this purpose. Repeat the option to allow more purposes."
    )]
    ticket_purposes: Vec<TicketPurpose>,
    #[arg(long, help = "Allow tickets for forwarded connections.")]
    allow_forwarded_tickets: bool,
    #[arg(
        long,
        value_name = "level",
        value_parser = PossibleValuesParser::new(LOG_LEVELS).try_map(|name| log_level(&name)),
        help = "Log only messages of this level or of a higher level."
    )]
    log_level: Option<Level>,
}

#[derive(Debug, Subcommand)]
enum Selected {
    #[command(
        about = "Create a key that every connected security key can decrypt.",
        long_about = "Create a key that every connected security key can decrypt. Connect two or \
                      more security keys, and touch each security key twice.",
        args_override_self = true
    )]
    Keygen(Keygen),
    #[command(
        about = "Move an OpenSSH private key file into the agent.",
        long_about = "Move an ssh-mldsa44-ed25519 or ssh-mldsa87-p384 OpenSSH private key \
                      file into the agent. The file can't have a passphrase.",
        args_override_self = true
    )]
    Import(Import),
    #[command(
        about = "Add a security key that can decrypt a key.",
        long_about = "Add a security key that can decrypt <key>. Connect the new security key. \
                      Touch one of the security keys that can already decrypt the key, and then \
                      touch the new security key twice.",
        args_override_self = true
    )]
    Enroll(Enroll),
    #[command(
        about = "Remove a security key from a key.",
        long_about = "Remove <security key> from <key>. Touch one of the other security keys that \
                      can decrypt the key. The command fails for the last security key that can \
                      decrypt the key.",
        args_override_self = true
    )]
    Unenroll(Unenroll),
    #[command(
        about = "Delete a stored key.",
        long_about = "Delete a stored key. Touch one of its security keys. Root doesn't need to \
                      touch a security key.",
        args_override_self = true
    )]
    Delete(Key),
    #[command(
        about = "Print the key file of a key.",
        long_about = "Print the key file of a key. Touch one of its security keys. Root doesn't \
                      need to touch a security key.",
        args_override_self = true
    )]
    Export(Export),
    #[command(
        about = "Add an OpenSSH user certificate to a stored key.",
        args_override_self = true
    )]
    Certify(Certify),
    #[command(
        about = "Delete the certificate of a stored key.",
        args_override_self = true
    )]
    Uncertify(Key),
    #[command(
        about = "List the keys of the agent and the problems with key files and constraints.",
        long_about = "List each key with its source, its fingerprint, and the security keys that \
                      can decrypt it. The source is declared (in the configuration), stored \
                      (created or imported with agent-crabs), or added (with ssh-add). The \
                      command also reports problems with key files and constraints.",
        args_override_self = true
    )]
    List(Socket),
    #[command(
        about = "Print whether the agent is locked, the number of keys and tickets, and the \
                 state of the salt secret.",
        args_override_self = true
    )]
    Status(Socket),
    #[command(about = "End the tickets of this terminal.")]
    Forget(Forget),
    #[command(
        about = "Export, import, or generate the salt secret. Only root can run this command.",
        subcommand_value_name = "command",
        args_override_self = true
    )]
    SaltSecret {
        #[command(subcommand)]
        command: Salt,
    },
    #[command(about = "Print the completion script for a shell.")]
    Completions {
        #[arg(
            value_name = "shell",
            value_enum,
            help = "The shell to print the script for."
        )]
        shell: CompletionShell,
    },
    #[command(about = "Print the version.")]
    Version,
    #[command(about = "Print this help text or the help text of a command.")]
    Help {
        #[arg(
            value_name = "command",
            value_parser = PossibleValuesParser::new(HELP_TOPICS),
            help = "The command to print the help text of."
        )]
        command: Option<String>,
    },
    #[command(about = "Start the agent.", hide = true, args_override_self = true)]
    Daemon(Daemon),
    #[command(
        about = "Start the prompt service, which displays the requests of the agent.",
        hide = true,
        args_override_self = true
    )]
    Prompt(PromptSocket),
    #[command(about = "Display one request in a window.", hide = true)]
    PromptWindow,
}

#[derive(Debug, Parser)]
#[command(
    name = NAME,
    about = ABOUT,
    after_help = AFTER_HELP,
    help_template = TEMPLATE,
    max_term_width = HELP_WIDTH,
    subcommand_value_name = "command",
    override_usage = USAGE,
    arg_required_else_help = true,
    args_conflicts_with_subcommands = true,
    disable_help_flag = true,
    disable_version_flag = true,
    disable_help_subcommand = true
)]
struct Arguments {
    #[arg(short = 'h', long, exclusive = true, help = "Print this help text.")]
    help: bool,
    #[arg(short = 'V', long, exclusive = true, help = "Print the version.")]
    version: bool,
    #[command(subcommand)]
    selected: Option<Selected>,
}

fn help_flag() -> Arg {
    Arg::new(HELP)
        .short('h')
        .long(HELP)
        .action(ArgAction::Help)
        .help("Print this help text.")
}

fn with_help(command: clap::Command) -> clap::Command {
    command
        .help_template(TEMPLATE)
        .disable_help_flag(true)
        .arg(help_flag())
        .mut_subcommands(with_help)
}

pub fn command() -> clap::Command {
    Arguments::command().mut_subcommands(with_help)
}

fn keygen_options(comment: Option<String>, flags: KeyFlags) -> KeygenOptions {
    KeygenOptions {
        socket: flags.socket.socket,
        comment,
        output: flags.output,
        allowed_signers: flags.allowed_signers,
        minimum_devices: flags.minimum_devices,
        user_verification: flags.user_verification,
        algorithm: KeyAlgorithm::default(),
    }
}

fn key_command(key: String, socket: Socket) -> KeyCommandOptions {
    KeyCommandOptions {
        socket: socket.socket,
        key,
        ..KeyCommandOptions::default()
    }
}

fn help_of(topic: Option<String>) -> Result<Command, clap::Error> {
    let mut root = command();
    let Some(topic) = topic else {
        return Ok(Command::Help(root.render_help().to_string()));
    };
    match root.try_get_matches_from_mut([NAME, topic.as_str(), "--help"]) {
        Err(error) if error.kind() == ErrorKind::DisplayHelp => {
            Ok(Command::Help(error.render().to_string()))
        }
        Err(error) => Err(error),
        Ok(_) => Ok(Command::Help(root.render_help().to_string())),
    }
}

fn salt_secret(command: Salt) -> Command {
    let (command, socket) = match command {
        Salt::Export(socket) => (SaltCommand::Export, socket),
        Salt::Import(socket) => (SaltCommand::Import, socket),
        Salt::Generate(socket) => (SaltCommand::Generate, socket),
    };
    Command::SaltSecret(
        command,
        ClientOptions {
            socket: socket.socket,
        },
    )
}

fn daemon_options(daemon: Daemon) -> DaemonOptions {
    DaemonOptions {
        agent_socket: daemon.agent_socket,
        prompt_socket: daemon.prompt_socket,
        state_directory: daemon.state_directory,
        log_level: daemon.log_level,
        touch_timeout: daemon.touch_timeout,
        device_wait: daemon.device_wait,
        tickets: TicketOptions {
            minutes: daemon.ticket_minutes,
            purposes: daemon.ticket_purposes,
            programs: daemon.ticket_programs,
            allow_forwarded: daemon.allow_forwarded_tickets,
        },
    }
}

fn selected(selected: Selected) -> Result<Command, clap::Error> {
    Ok(match selected {
        Selected::Keygen(keygen) => {
            let mut options = keygen_options(keygen.comment, keygen.flags);
            options.algorithm = match keygen.key_type {
                KeyType::MlDsa44Ed25519 => KeyAlgorithm::MlDsa44Ed25519,
                KeyType::MlDsa87P384 => KeyAlgorithm::MlDsa87P384,
            };
            Command::Keygen(options)
        }
        Selected::Import(import) => {
            Command::Import(import.path, keygen_options(import.comment, import.flags))
        }
        Selected::Enroll(enroll) => Command::Enroll(EnrollOptions {
            socket: enroll.socket.socket,
            key: enroll.key,
            user_verification: enroll.user_verification,
        }),
        Selected::Unenroll(unenroll) => Command::Unenroll(KeyCommandOptions {
            security_key: unenroll.security_key,
            ..key_command(unenroll.key, unenroll.socket)
        }),
        Selected::Delete(key) => Command::Delete(key_command(key.key, key.socket)),
        Selected::Export(export) => Command::Export(KeyCommandOptions {
            output: export.output,
            ..key_command(export.key, export.socket)
        }),
        Selected::Certify(certify) => Command::Certify(key_command(certify.path, certify.socket)),
        Selected::Uncertify(key) => Command::Uncertify(key_command(key.key, key.socket)),
        Selected::List(socket) => Command::List(ClientOptions {
            socket: socket.socket,
        }),
        Selected::Status(socket) => Command::Status(ClientOptions {
            socket: socket.socket,
        }),
        Selected::Forget(forget) => Command::Forget(ForgetOptions {
            socket: forget.user.or(forget.socket.socket),
            all: forget.all,
        }),
        Selected::SaltSecret { command } => salt_secret(command),
        Selected::Completions { shell } => Command::Completions(shell),
        Selected::Version => Command::Version,
        Selected::Help { command } => return help_of(command),
        Selected::Daemon(daemon) => Command::Daemon(daemon_options(daemon)),
        Selected::Prompt(socket) => Command::Prompt(BrokerOptions {
            socket: socket.socket,
        }),
        Selected::PromptWindow => Command::PromptWindow,
    })
}

pub fn parse<I>(arguments: I) -> Result<Command, clap::Error>
where
    I: IntoIterator,
    I::Item: Into<OsString>,
{
    let arguments = std::iter::once(OsString::from(NAME))
        .chain(arguments.into_iter().map(Into::into))
        .collect::<Vec<OsString>>();
    let mut root = command();
    let matches = match root.try_get_matches_from_mut(arguments) {
        Ok(matches) => matches,
        Err(error) if error.kind() == ErrorKind::DisplayHelp => {
            return Ok(Command::Help(error.render().to_string()));
        }
        Err(error) => return Err(error),
    };
    let parsed = Arguments::from_arg_matches(&matches).map_err(|error| error.format(&mut root))?;
    if parsed.help {
        return Ok(Command::Help(root.render_help().to_string()));
    }
    if parsed.version {
        return Ok(Command::Version);
    }
    match parsed.selected {
        Some(chosen) => selected(chosen),
        None => Err(root.error(ErrorKind::MissingSubcommand, "a command is required")),
    }
}

pub fn execute(command: Command, output: &mut impl Write) -> io::Result<()> {
    match command {
        Command::Help(text) => output.write_all(text.as_bytes()),
        Command::Version => writeln!(output, "{NAME} {VERSION}"),
        Command::Completions(shell) => output.write_all(&completion_script(shell)),
        Command::Daemon(options) => daemon::run(&options).map_err(io::Error::other),
        Command::Prompt(options) => broker::run(&options),
        Command::PromptWindow => dialog::run(),
        Command::Forget(options) => client::forget(&options),
        Command::Keygen(options) => client::keygen(&options, output, &mut io::stderr()),
        Command::Import(source, options) => {
            client::import(&options, &source, output, &mut io::stderr())
        }
        Command::Enroll(options) => client::enroll(&options, output),
        Command::Unenroll(options) => client::unenroll(&options, output),
        Command::Delete(options) => client::delete(&options, output),
        Command::Export(options) => client::export(&options, output),
        Command::Certify(options) => client::certify(&options, output),
        Command::Uncertify(options) => client::uncertify(&options, output),
        Command::List(options) => client::list(&options, output),
        Command::Status(options) => client::status(&options, output),
        Command::SaltSecret(command, options) => {
            client::salt_secret(&options, command, &mut io::stdin().lock(), output)
        }
    }?;
    output.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::ticket::TicketOptions;

    #[test]
    fn management_commands_are_parsed() {
        let socket = ClientOptions {
            socket: Some("/run/agent.sock".into()),
        };
        assert_eq!(
            parse(["list"]).unwrap(),
            Command::List(ClientOptions::default())
        );
        assert_eq!(
            parse(["status", "--socket", "/run/agent.sock"]).unwrap(),
            Command::Status(socket.clone())
        );
        assert_eq!(
            parse(["salt-secret", "export"]).unwrap(),
            Command::SaltSecret(SaltCommand::Export, ClientOptions::default())
        );
        assert_eq!(
            parse(["salt-secret", "import", "--socket", "/run/agent.sock"]).unwrap(),
            Command::SaltSecret(SaltCommand::Import, socket)
        );
        assert_eq!(
            parse(["salt-secret", "generate"]).unwrap(),
            Command::SaltSecret(SaltCommand::Generate, ClientOptions::default())
        );
        assert!(is_help(&parse(["list", "--help"])));
        assert!(is_help(&parse(["salt-secret", "--help"])));
        assert!(parse(["salt-secret"]).is_err());
        assert!(parse(["salt-secret", "rotate"]).is_err());
        assert!(parse(["list", "--all"]).is_err());
    }

    #[test]
    fn keygen_options_are_parsed() {
        assert_eq!(
            parse(["keygen"]).unwrap(),
            Command::Keygen(KeygenOptions::default())
        );
        assert_eq!(
            parse([
                "keygen",
                "-C",
                "user@example.org",
                "-o",
                "/tmp/key.pub",
                "--allowed-signers",
                "/tmp/allowed",
                "--min-devices",
                "2",
                "--user-verification",
                "--socket",
                "/run/agent.sock",
            ])
            .unwrap(),
            Command::Keygen(KeygenOptions {
                socket: Some("/run/agent.sock".into()),
                comment: Some("user@example.org".into()),
                output: Some("/tmp/key.pub".into()),
                allowed_signers: Some("/tmp/allowed".into()),
                minimum_devices: 2,
                user_verification: true,
                algorithm: KeyAlgorithm::MlDsa44Ed25519,
            })
        );
        assert!(is_help(&parse(["keygen", "--help"])));
        assert!(parse(["keygen", "--min-devices", "0"]).is_err());
        assert!(parse(["keygen", "--min-devices", "17"]).is_err());
        assert!(parse(["keygen", "extra"]).is_err());
    }

    #[test]
    fn import_options_are_parsed() {
        assert_eq!(
            parse(["import", "/tmp/id", "--min-devices", "2"]).unwrap(),
            Command::Import(
                "/tmp/id".into(),
                KeygenOptions {
                    minimum_devices: 2,
                    ..KeygenOptions::default()
                }
            )
        );
        assert_eq!(
            parse(["import", "-C", "work", "/tmp/id"]).unwrap(),
            Command::Import(
                "/tmp/id".into(),
                KeygenOptions {
                    comment: Some("work".into()),
                    ..KeygenOptions::default()
                }
            )
        );
        assert!(is_help(&parse(["import", "--help"])));
        assert!(parse(["import"]).is_err());
        assert!(parse(["import", "/tmp/a", "/tmp/b"]).is_err());
    }

    #[test]
    fn enroll_options_are_parsed() {
        assert_eq!(
            parse(["enroll", "SHA256:abc", "--user-verification"]).unwrap(),
            Command::Enroll(EnrollOptions {
                socket: None,
                key: "SHA256:abc".into(),
                user_verification: true,
            })
        );
        assert!(is_help(&parse(["enroll", "--help"])));
        assert!(parse(["enroll"]).is_err());
        assert!(parse(["enroll", "a", "b"]).is_err());
    }

    #[test]
    fn key_commands_are_parsed() {
        assert_eq!(
            parse(["unenroll", "SHA256:abc", "2"]).unwrap(),
            Command::Unenroll(KeyCommandOptions {
                key: "SHA256:abc".into(),
                security_key: "2".into(),
                ..KeyCommandOptions::default()
            })
        );
        assert!(parse(["unenroll", "SHA256:abc"]).is_err());
        assert!(parse(["unenroll", "a", "b", "c"]).is_err());
        assert_eq!(
            parse(["delete", "--socket", "/tmp/s", "SHA256:abc"]).unwrap(),
            Command::Delete(KeyCommandOptions {
                socket: Some("/tmp/s".into()),
                key: "SHA256:abc".into(),
                ..KeyCommandOptions::default()
            })
        );
        assert!(parse(["delete", "-o", "/tmp/k", "SHA256:abc"]).is_err());
        assert_eq!(
            parse(["export", "SHA256:abc", "-o", "/tmp/k"]).unwrap(),
            Command::Export(KeyCommandOptions {
                key: "SHA256:abc".into(),
                output: Some("/tmp/k".into()),
                ..KeyCommandOptions::default()
            })
        );
        assert!(is_help(&parse(["export", "--help"])));
        assert_eq!(
            parse(["certify", "/tmp/key-cert.pub"]).unwrap(),
            Command::Certify(KeyCommandOptions {
                key: "/tmp/key-cert.pub".into(),
                ..KeyCommandOptions::default()
            })
        );
        assert_eq!(
            parse(["uncertify", "SHA256:abc"]).unwrap(),
            Command::Uncertify(KeyCommandOptions {
                key: "SHA256:abc".into(),
                ..KeyCommandOptions::default()
            })
        );
        assert!(parse(["certify"]).is_err());
        assert!(parse(["export"]).is_err());
    }

    #[test]
    fn forget_options_are_parsed() {
        assert_eq!(
            parse(["forget"]).unwrap(),
            Command::Forget(ForgetOptions::default())
        );
        assert_eq!(
            parse(["forget", "--all", "--socket", "/run/agent.sock"]).unwrap(),
            Command::Forget(ForgetOptions {
                socket: Some("/run/agent.sock".into()),
                all: true,
            })
        );
        assert!(is_help(&parse(["forget", "--help"])));
        assert!(parse(["forget", "--socket"]).is_err());
        assert!(parse(["forget", "extra"]).is_err());
    }

    #[test]
    fn forget_takes_the_socket_of_a_user() {
        assert_eq!(
            parse(["forget", "--user", "alice", "--all"]).unwrap(),
            Command::Forget(ForgetOptions {
                socket: Some("/run/agent-crabs/alice/agent.sock".into()),
                all: true,
            })
        );
        for refused in [
            ["forget", "--user", "alice", "--socket", "/run/agent.sock"],
            ["forget", "--socket", "/run/agent.sock", "--user", "alice"],
            ["forget", "--user", "alice", "--user", "bob"],
        ] {
            assert!(parse(refused).is_err(), "{refused:?}");
        }
        for name in ["", ".", "..", "a/b"] {
            assert!(parse(["forget", "--user", name]).is_err(), "{name}");
        }
    }

    #[test]
    fn ticket_options_are_parsed() {
        assert_eq!(
            parse([
                "daemon",
                "--ticket-minutes",
                "15",
                "--ticket-program",
                "/bin/ssh",
                "--ticket-program",
                "/bin/ssh-keygen",
                "--ticket-purpose",
                "sshsig:git",
                "--allow-forwarded-tickets",
            ])
            .unwrap(),
            Command::Daemon(DaemonOptions {
                tickets: TicketOptions {
                    minutes: Some(15),
                    purposes: vec![TicketPurpose::Signature(Some("git".into()))],
                    programs: vec!["/bin/ssh".into(), "/bin/ssh-keygen".into()],
                    allow_forwarded: true,
                },
                ..DaemonOptions::default()
            })
        );
        assert!(parse(["daemon", "--ticket-minutes", "61"]).is_err());
        assert!(parse(["daemon", "--ticket-minutes", "soon"]).is_err());
        assert!(parse(["daemon", "--ticket-purpose", "login"]).is_err());
        assert!(parse(["daemon", "--ticket-purpose", "sshsig:"]).is_err());
        assert!(parse(["daemon", "--ticket-program"]).is_err());
    }

    fn is_help(result: &Result<Command, clap::Error>) -> bool {
        matches!(result, Ok(Command::Help(_)))
    }

    fn output_of(command: Command) -> String {
        let mut output = Vec::new();
        execute(command, &mut output).unwrap();
        String::from_utf8(output).unwrap()
    }

    #[test]
    fn version_command_and_options_select_version() {
        for arguments in [["version"], ["--version"], ["-V"]] {
            assert_eq!(parse(arguments).unwrap(), Command::Version);
        }
    }

    #[test]
    fn help_command_and_options_select_help() {
        for arguments in [["help"], ["--help"], ["-h"]] {
            assert!(is_help(&parse(arguments)));
        }
    }

    #[test]
    fn missing_command_is_an_error() {
        let error = parse(Vec::<OsString>::new()).unwrap_err();
        assert_eq!(
            error.kind(),
            ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
        );
    }

    #[test]
    fn unknown_command_is_an_error() {
        let error = parse(["unknown"]).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidSubcommand);
    }

    #[test]
    fn extra_argument_is_an_error() {
        for (arguments, kind) in [
            (["version", "extra"], ErrorKind::UnknownArgument),
            (["--version", "--help"], ErrorKind::ArgumentConflict),
            (["-h", "-V"], ErrorKind::ArgumentConflict),
        ] {
            assert_eq!(parse(arguments).unwrap_err().kind(), kind, "{arguments:?}");
        }
    }

    #[test]
    fn option_values_can_start_with_a_hyphen() {
        assert_eq!(
            parse(["keygen", "-C", "-dash"]).unwrap(),
            parse(["keygen", "--comment=-dash"]).unwrap()
        );
        assert_eq!(
            parse(["list", "--socket", "-s"]).unwrap(),
            Command::List(ClientOptions {
                socket: Some("-s".into()),
            })
        );
    }

    #[test]
    fn help_topics_are_the_visible_commands() {
        let visible: Vec<String> = command()
            .get_subcommands()
            .filter(|subcommand| !subcommand.is_hide_set())
            .map(|subcommand| subcommand.get_name().to_owned())
            .filter(|name| name != HELP)
            .collect();
        assert_eq!(visible, HELP_TOPICS);
    }

    #[test]
    fn daemon_options_are_parsed() {
        assert_eq!(
            parse(["daemon"]).unwrap(),
            Command::Daemon(DaemonOptions::default())
        );
        assert_eq!(
            parse([
                "daemon",
                "--agent-socket",
                "/a",
                "--prompt-socket=/p",
                "--state-directory",
                "/s",
                "--log-level",
                "debug",
            ])
            .unwrap(),
            Command::Daemon(DaemonOptions {
                agent_socket: Some("/a".into()),
                prompt_socket: Some("/p".into()),
                state_directory: Some("/s".into()),
                log_level: Some(Level::Debug),
                touch_timeout: None,
                device_wait: None,
                tickets: TicketOptions::default(),
            })
        );
        assert!(parse(["daemon", "--log-level", "loud"]).is_err());
        assert_eq!(
            parse(["daemon", "--touch-timeout", "10", "--device-wait", "5"]).unwrap(),
            Command::Daemon(DaemonOptions {
                touch_timeout: Some(10),
                device_wait: Some(5),
                ..DaemonOptions::default()
            })
        );
        assert!(parse(["daemon", "--touch-timeout", "soon"]).is_err());
        assert!(parse(["daemon", "--touch-timeout", "3601"]).is_err());
        assert!(parse(["daemon", "--device-wait", "18446744073709551615"]).is_err());
        assert!(parse(["daemon", "--agent-socket"]).is_err());
        assert!(parse(["daemon", "extra"]).is_err());
        assert!(is_help(&parse(["daemon", "--help"])));
        assert!(is_help(&parse(["prompt", "--help"])));
        assert_eq!(
            parse(["prompt"]).unwrap(),
            Command::Prompt(BrokerOptions { socket: None })
        );
        assert_eq!(
            parse(["prompt", "--socket", "/run/test/prompt.sock"]).unwrap(),
            Command::Prompt(BrokerOptions {
                socket: Some("/run/test/prompt.sock".into())
            })
        );
        assert!(parse(["prompt", "--unknown"]).is_err());
    }

    #[test]
    fn unknown_option_is_an_error() {
        assert!(parse(["--unknown"]).is_err());
    }

    #[test]
    fn version_output_has_name_and_version() {
        assert_eq!(output_of(Command::Version), format!("{NAME} {VERSION}\n"));
    }

    #[test]
    fn help_output_is_the_help_text() {
        let text = command().render_help().to_string();
        assert_eq!(output_of(Command::Help(text.clone())), text);
        assert!(text.starts_with("Usage: agent-crabs"));
    }

    #[test]
    fn help_text_is_ascii_and_fits_in_79_columns() {
        const MAXIMUM_LINE_LENGTH: usize = 79;
        let mut root = command().term_width(MAXIMUM_LINE_LENGTH);
        root.build();
        let mut texts = vec![root.render_long_help().to_string()];
        for subcommand in root.get_subcommands_mut() {
            texts.push(subcommand.render_long_help().to_string());
        }
        for text in texts {
            assert!(text.is_ascii());
            assert!(
                text.lines().all(|line| line.len() <= MAXIMUM_LINE_LENGTH),
                "{text}"
            );
        }
    }

    #[test]
    fn keygen_types_are_parsed() {
        assert_eq!(
            parse(["keygen", "-t", "mldsa87-p384"]).unwrap(),
            Command::Keygen(KeygenOptions {
                algorithm: KeyAlgorithm::MlDsa87P384,
                ..KeygenOptions::default()
            })
        );
        assert_eq!(
            parse(["keygen", "--type", "mldsa44-ed25519", "-C", "work"]).unwrap(),
            Command::Keygen(KeygenOptions {
                comment: Some("work".into()),
                ..KeygenOptions::default()
            })
        );
        assert!(is_help(&parse([
            "keygen",
            "--type",
            "mldsa87-p384",
            "--help"
        ])));
        assert!(parse(["keygen", "--type", "ed25519"]).is_err());
        assert!(parse(["keygen", "--type"]).is_err());
        assert!(parse(["import", "/tmp/id", "-t", "mldsa87-p384"]).is_err());
        assert!(parse(["import", "/tmp/id", "--type", "mldsa87-p384"]).is_err());
        for written in [
            ["keygen", "-tmldsa87-p384"],
            ["keygen", "--type=mldsa87-p384"],
        ] {
            assert_eq!(
                parse(written).unwrap(),
                Command::Keygen(KeygenOptions {
                    algorithm: KeyAlgorithm::MlDsa87P384,
                    ..KeygenOptions::default()
                })
            );
        }
        assert_eq!(
            parse(["keygen", "-t", "mldsa87-p384", "-t", "mldsa44-ed25519"]).unwrap(),
            Command::Keygen(KeygenOptions::default())
        );
        assert_eq!(
            parse(["keygen", "-t", "rsa"]).unwrap_err().kind(),
            ErrorKind::InvalidValue
        );
    }

    #[test]
    fn a_touch_timeout_needs_at_least_one_second() {
        assert!(parse(["daemon", "--touch-timeout", "0"]).is_err());
        assert_eq!(
            parse(["daemon", "--touch-timeout", "1", "--device-wait", "0"]).unwrap(),
            Command::Daemon(DaemonOptions {
                touch_timeout: Some(1),
                device_wait: Some(0),
                ..DaemonOptions::default()
            })
        );
    }
}
