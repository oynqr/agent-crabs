use std::ffi::OsString;
use std::io::{self, Write};
use std::path::PathBuf;

use crate::broker::{self, BrokerOptions};
use crate::client::{
    self, ClientOptions, EnrollOptions, ForgetOptions, KeyCommandOptions, KeygenOptions,
    SaltCommand,
};
use crate::daemon::ticket::{MAXIMUM_TICKET_MINUTES, TicketPurpose};
use crate::daemon::{self, DaemonOptions, log::Level};
use crate::dialog;
use crate::keyfile::MAXIMUM_WRAPS;

pub const NAME: &str = env!("CARGO_PKG_NAME");
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub const HELP: &str = "\
Usage: agent-crabs <command>

agent-crabs is an SSH agent. It keeps post-quantum SSH keys encrypted.
A FIDO2 security key is necessary to decrypt a key.

Commands:
  daemon         Start the agent. Usually, systemd starts this command.
  prompt         Show the requests of the agent to the user. Usually, a
                 systemd user service starts this command.
  prompt-window  Show one request in a window. Only the prompt command
                 starts this command.
  keygen         Make a new key in the agent. Each usable connected
                 security key can decrypt the new key. The command shows
                 these security keys.
  import <path>  Encrypt an ssh-mldsa44-ed25519 or ssh-mldsa87-p384 private
                 key file of OpenSSH in the agent. Each usable connected
                 security key can decrypt the key. The file must not have a
                 passphrase. With --allowed-signers, also give --comment.
  enroll <key>   Add a connected security key to a key of the agent. Give
                 the fingerprint of the key. The list command shows it.
  unenroll <key> <security key>
                 Remove a security key from a key of the agent. Give the
                 fingerprint of the key and the name of the security key or
                 its number in the output of the list command. Touch one of
                 the other security keys of the key.
  delete <key>   Remove a key from the state directory of the agent. Touch a
                 security key of the key. Root does not touch a security key.
  export <key>   Show the encrypted key file of a key. You can declare this
                 file in the configuration.
  certify <path> Add an OpenSSH user certificate to a key in the state
                 directory. The agent shows the certificate as one more key.
  uncertify <key>
                 Remove the certificate of a key from the state directory.
                 Give the fingerprint of the key.
  forget         Remove the tickets of this terminal from the agent.
  list           Show the keys of the agent, their fingerprints and the
                 security keys that can decrypt each key.
  status         Show the state of the agent.
  salt-secret    Export, import or make the salt secret. Only root can use
                 this command.
  version        Show the version.
  help           Show this help text.

Options:
  -h, --help     Show this help text.
  -V, --version  Show the version.

Options of the daemon command:
  --agent-socket <path>      Make the agent socket at this path.
  --prompt-socket <path>     Make the prompt socket at this path.
  --state-directory <path>   Keep the keys and the salt secret in this
                             directory.
  --touch-timeout <seconds>  Wait this number of seconds for a touch on the
                             security key. The default is 30. The maximum
                             is 3600.
  --device-wait <seconds>    Wait this number of seconds for a security key
                             that is not connected. The default is 0. The
                             maximum is 3600.
  --log-level <level>        Write only the messages of this level or of a
                             higher level: error, warning, notice, info or
                             debug.
  --ticket-minutes <minutes> After a touch, keep the decrypted key for this
                             number of minutes for the terminal of the
                             program. This is a ticket. The programs in that
                             terminal can then use the key without a touch.
                             The default is 0 (no tickets). The maximum is
                             60.
  --ticket-program <path>    Give tickets only to the connections that this
                             program opens, for example the ssh program of
                             OpenSSH. Tickets need at least one program. You
                             can give this option more than one time.
  --ticket-purpose <purpose> Give tickets only for this purpose: userauth,
                             userauth:<host key fingerprint>, sshsig or
                             sshsig:<namespace>. You can give this option
                             more than one time. The default is userauth and
                             sshsig.
  --allow-forwarded-tickets  Give tickets also for requests that come
                             through a forwarded agent.

Without the two socket options, the daemon command uses the sockets that it
gets from systemd.

Options of the prompt command:
  --socket <path>            Connect to the prompt socket at this path. The
                             default is /run/agent-crabs/<user>/prompt.sock.

Options of the keygen and import commands:
  -C, --comment <text>       Give this comment to the key. The default is
                             <user>@<host>. For the import command, the
                             default is the comment in the file.
  -o, --output <path>        Write the public key to this new file. The
                             default is the standard output.
  --allowed-signers <path>   Add a line for the key to this allowed signers
                             file for git. The comment is the principal.
  --min-devices <number>     Make the key only if this number of usable
                             security keys is connected. The default is 1.
                             The maximum is 16.
  --user-verification        Ask for the PIN or the fingerprint at each use
                             of the key.
  -t, --type <type>          Make a key of this type: mldsa44-ed25519 or
                             mldsa87-p384. The default is mldsa44-ed25519.
                             Only the keygen command accepts this option.

Options of the enroll command:
  --user-verification        Ask for the PIN or the fingerprint at each use
                             of the key with the new security key. If each
                             security key of the key asks for it, the new
                             security key also asks for it.

Options of the export command:
  -o, --output <path>        Write the key file to this file. The file must
                             not exist.

Options of the forget command:
  --all                      Remove all tickets.
  --user <name>              Use the agent socket of this user. Root uses
                             this option, for example before the computer
                             goes to sleep.

Options of the forget, keygen, import, enroll, unenroll, delete, export,
certify, uncertify, list, status and salt-secret commands:
  --socket <path>            Use the agent socket at this path. The default
                             is the value of SSH_AUTH_SOCK.

Subcommands of the salt-secret command:
  export                     Write the salt secret as text. Keep this text
                             in a safe location.
  import                     Read the text of a salt secret from the
                             standard input and use that salt secret. This
                             is possible only if no key uses the current
                             salt secret.
  generate                   Make a new salt secret. This is possible only
                             if no key uses the current salt secret. If the
                             salt secret is missing, this is possible only
                             if no key file exists.
";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Help,
    Version,
    Daemon(DaemonOptions),
    Prompt(BrokerOptions),
    PromptWindow,
    Forget(ForgetOptions),
    Keygen(KeygenOptions),
    KeygenMldsa87P384(KeygenOptions),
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

pub const MAXIMUM_WAIT_SECONDS: u64 = 3600;
const MLDSA44_ED25519_TYPE: &str = "mldsa44-ed25519";
const MLDSA87_P384_TYPE: &str = "mldsa87-p384";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum KeyType {
    #[default]
    MlDsa44Ed25519,
    MlDsa87P384,
}

fn key_type(value: &str) -> Result<KeyType, lexopt::Error> {
    match value {
        MLDSA44_ED25519_TYPE => Ok(KeyType::MlDsa44Ed25519),
        MLDSA87_P384_TYPE => Ok(KeyType::MlDsa87P384),
        _ => Err(format!(
            "unknown key type \"{value}\": give {MLDSA44_ED25519_TYPE} or {MLDSA87_P384_TYPE}"
        )
        .into()),
    }
}

fn seconds(parser: &mut lexopt::Parser) -> Result<u64, lexopt::Error> {
    use lexopt::ValueExt as _;

    let value: u64 = parser.value()?.parse()?;
    if value > MAXIMUM_WAIT_SECONDS {
        return Err(lexopt::Error::Custom(
            format!("the maximum is {MAXIMUM_WAIT_SECONDS} seconds").into(),
        ));
    }
    Ok(value)
}

fn minutes(parser: &mut lexopt::Parser) -> Result<u64, lexopt::Error> {
    use lexopt::ValueExt as _;

    let value: u64 = parser.value()?.parse()?;
    if value > MAXIMUM_TICKET_MINUTES {
        return Err(lexopt::Error::Custom(
            format!("the maximum is {MAXIMUM_TICKET_MINUTES} minutes").into(),
        ));
    }
    Ok(value)
}

fn parse_daemon(parser: &mut lexopt::Parser) -> Result<Option<DaemonOptions>, lexopt::Error> {
    use lexopt::prelude::*;

    let mut options = DaemonOptions::default();
    while let Some(argument) = parser.next()? {
        match argument {
            Short('h') | Long("help") => return Ok(None),
            Long("agent-socket") => options.agent_socket = Some(parser.value()?.into()),
            Long("prompt-socket") => options.prompt_socket = Some(parser.value()?.into()),
            Long("state-directory") => options.state_directory = Some(parser.value()?.into()),
            Long("touch-timeout") => options.touch_timeout = Some(seconds(parser)?),
            Long("device-wait") => options.device_wait = Some(seconds(parser)?),
            Long("ticket-minutes") => options.tickets.minutes = Some(minutes(parser)?),
            Long("ticket-program") => options.tickets.programs.push(parser.value()?.string()?),
            Long("ticket-purpose") => {
                let text = parser.value()?.string()?;
                let purpose = TicketPurpose::parse(&text)
                    .ok_or_else(|| format!("unknown ticket purpose \"{text}\""))?;
                options.tickets.purposes.push(purpose);
            }
            Long("allow-forwarded-tickets") => options.tickets.allow_forwarded = true,
            Long("log-level") => {
                let name = parser.value()?.string()?;
                let level = Level::from_name(&name)
                    .ok_or_else(|| format!("unknown log level \"{name}\""))?;
                options.log_level = Some(level);
            }
            _ => return Err(argument.unexpected()),
        }
    }
    Ok(Some(options))
}

fn parse_prompt(parser: &mut lexopt::Parser) -> Result<Option<BrokerOptions>, lexopt::Error> {
    use lexopt::prelude::*;

    let mut options = BrokerOptions { socket: None };
    while let Some(argument) = parser.next()? {
        match argument {
            Short('h') | Long("help") => return Ok(None),
            Long("socket") => options.socket = Some(parser.value()?.into()),
            _ => return Err(argument.unexpected()),
        }
    }
    Ok(Some(options))
}

fn parse_forget(parser: &mut lexopt::Parser) -> Result<Option<ForgetOptions>, lexopt::Error> {
    use lexopt::prelude::*;

    let mut options = ForgetOptions::default();
    let mut user = None;
    while let Some(argument) = parser.next()? {
        match argument {
            Short('h') | Long("help") => return Ok(None),
            Long("socket") if user.is_none() => options.socket = Some(parser.value()?.into()),
            Long("user") if options.socket.is_none() => {
                let name = parser.value()?.string()?;
                options.socket = Some(
                    crate::broker::user_socket(&name, crate::broker::AGENT_SOCKET_FILE_NAME)
                        .ok_or_else(|| {
                            lexopt::Error::Custom("the user name is not valid".into())
                        })?,
                );
                user = Some(name);
            }
            Long("socket" | "user") => {
                return Err(lexopt::Error::Custom(
                    "give one --socket option or one --user option".into(),
                ));
            }
            Long("all") => options.all = true,
            _ => return Err(argument.unexpected()),
        }
    }
    Ok(Some(options))
}

fn devices(parser: &mut lexopt::Parser) -> Result<u32, lexopt::Error> {
    use lexopt::ValueExt as _;

    let value: u32 = parser.value()?.parse()?;
    if value == 0 || usize::try_from(value).is_ok_and(|value| value > MAXIMUM_WRAPS) {
        return Err(lexopt::Error::Custom(
            format!("give a number from 1 to {MAXIMUM_WRAPS}").into(),
        ));
    }
    Ok(value)
}

fn parse_keygen(parser: &mut lexopt::Parser) -> Result<Command, lexopt::Error> {
    let mut chosen_type = KeyType::default();
    let options = parse_key_options(parser, None, Some(&mut chosen_type))?;
    Ok(match (options, chosen_type) {
        (None, _) => Command::Help,
        (Some(options), KeyType::MlDsa44Ed25519) => Command::Keygen(options),
        (Some(options), KeyType::MlDsa87P384) => Command::KeygenMldsa87P384(options),
    })
}

fn parse_import(parser: &mut lexopt::Parser) -> Result<Command, lexopt::Error> {
    let mut source = None;
    let options = parse_key_options(parser, Some(&mut source), None)?;
    match (options, source) {
        (None, _) => Ok(Command::Help),
        (Some(options), Some(source)) => Ok(Command::Import(source, options)),
        (Some(_), None) => Err("give the path of the private key file".into()),
    }
}

fn parse_enroll(parser: &mut lexopt::Parser) -> Result<Command, lexopt::Error> {
    use lexopt::prelude::*;

    let mut options = EnrollOptions::default();
    let mut key = None;
    while let Some(argument) = parser.next()? {
        match argument {
            Short('h') | Long("help") => return Ok(Command::Help),
            Long("socket") => options.socket = Some(parser.value()?.into()),
            Long("user-verification") => options.user_verification = true,
            Value(value) if key.is_none() => key = Some(value.string()?),
            _ => return Err(argument.unexpected()),
        }
    }
    options.key = key.ok_or("give the fingerprint of the key")?;
    Ok(Command::Enroll(options))
}

fn parse_key_command(
    parser: &mut lexopt::Parser,
    names: &[&str],
    with_output: bool,
) -> Result<Option<KeyCommandOptions>, lexopt::Error> {
    use lexopt::prelude::*;

    let mut options = KeyCommandOptions::default();
    let mut values = Vec::with_capacity(names.len());
    while let Some(argument) = parser.next()? {
        match argument {
            Short('h') | Long("help") => return Ok(None),
            Long("socket") => options.socket = Some(parser.value()?.into()),
            Short('o') | Long("output") if with_output => {
                options.output = Some(parser.value()?.into());
            }
            Value(value) if values.len() < names.len() => values.push(value.string()?),
            _ => return Err(argument.unexpected()),
        }
    }
    if let Some(missing) = names.get(values.len()) {
        return Err(format!("give the {missing}").into());
    }
    let mut values = values.into_iter();
    options.key = values.next().unwrap_or_default();
    options.security_key = values.next().unwrap_or_default();
    Ok(Some(options))
}

fn parse_key_options(
    parser: &mut lexopt::Parser,
    mut source: Option<&mut Option<PathBuf>>,
    mut chosen_type: Option<&mut KeyType>,
) -> Result<Option<KeygenOptions>, lexopt::Error> {
    use lexopt::prelude::*;

    let mut options = KeygenOptions::default();
    while let Some(argument) = parser.next()? {
        match argument {
            Short('h') | Long("help") => return Ok(None),
            Value(value) if source.as_ref().is_some_and(|source| source.is_none()) => {
                if let Some(source) = source.as_deref_mut() {
                    *source = Some(value.into());
                }
            }
            Long("socket") => options.socket = Some(parser.value()?.into()),
            Short('C') | Long("comment") => options.comment = Some(parser.value()?.string()?),
            Short('o') | Long("output") => options.output = Some(parser.value()?.into()),
            Long("allowed-signers") => options.allowed_signers = Some(parser.value()?.into()),
            Long("min-devices") => options.minimum_devices = devices(parser)?,
            Long("user-verification") => options.user_verification = true,
            Short('t') | Long("type") if chosen_type.is_some() => {
                let value = key_type(&parser.value()?.string()?)?;
                if let Some(chosen_type) = chosen_type.as_deref_mut() {
                    *chosen_type = value;
                }
            }
            _ => return Err(argument.unexpected()),
        }
    }
    Ok(Some(options))
}

fn parse_client(parser: &mut lexopt::Parser) -> Result<Option<ClientOptions>, lexopt::Error> {
    use lexopt::prelude::*;

    let mut options = ClientOptions::default();
    while let Some(argument) = parser.next()? {
        match argument {
            Short('h') | Long("help") => return Ok(None),
            Long("socket") => options.socket = Some(parser.value()?.into()),
            _ => return Err(argument.unexpected()),
        }
    }
    Ok(Some(options))
}

fn parse_salt_secret(parser: &mut lexopt::Parser) -> Result<Command, lexopt::Error> {
    use lexopt::prelude::*;

    let command = match parser.next()? {
        Some(Value(value)) => match value.string()?.as_str() {
            "export" => SaltCommand::Export,
            "import" => SaltCommand::Import,
            "generate" => SaltCommand::Generate,
            unknown => return Err(format!("unknown salt-secret command \"{unknown}\"").into()),
        },
        Some(Short('h') | Long("help")) => return Ok(Command::Help),
        Some(argument) => return Err(argument.unexpected()),
        None => return Err("give export, import or generate".into()),
    };
    Ok(parse_client(parser)?.map_or(Command::Help, |options| {
        Command::SaltSecret(command, options)
    }))
}

pub fn parse<I>(arguments: I) -> Result<Command, lexopt::Error>
where
    I: IntoIterator,
    I::Item: Into<OsString>,
{
    use lexopt::prelude::*;

    let mut parser = lexopt::Parser::from_args(arguments);
    let Some(argument) = parser.next()? else {
        return Err("a command is necessary".into());
    };
    let command = match argument {
        Short('h') | Long("help") => Command::Help,
        Short('V') | Long("version") => Command::Version,
        Value(value) => match value.string()?.as_str() {
            "help" => Command::Help,
            "version" => Command::Version,
            "prompt-window" => Command::PromptWindow,
            "daemon" => {
                return parse_daemon(&mut parser)
                    .map(|options| options.map_or(Command::Help, Command::Daemon));
            }
            "prompt" => {
                return parse_prompt(&mut parser)
                    .map(|options| options.map_or(Command::Help, Command::Prompt));
            }
            "forget" => {
                return parse_forget(&mut parser)
                    .map(|options| options.map_or(Command::Help, Command::Forget));
            }
            "keygen" => return parse_keygen(&mut parser),
            "import" => return parse_import(&mut parser),
            "enroll" => return parse_enroll(&mut parser),
            "unenroll" => {
                return parse_key_command(
                    &mut parser,
                    &["fingerprint of the key", "security key"],
                    false,
                )
                .map(|options| options.map_or(Command::Help, Command::Unenroll));
            }
            "delete" => {
                return parse_key_command(&mut parser, &["fingerprint of the key"], false)
                    .map(|options| options.map_or(Command::Help, Command::Delete));
            }
            "export" => {
                return parse_key_command(&mut parser, &["fingerprint of the key"], true)
                    .map(|options| options.map_or(Command::Help, Command::Export));
            }
            "certify" => {
                return parse_key_command(&mut parser, &["path of the certificate"], false)
                    .map(|options| options.map_or(Command::Help, Command::Certify));
            }
            "uncertify" => {
                return parse_key_command(&mut parser, &["fingerprint of the key"], false)
                    .map(|options| options.map_or(Command::Help, Command::Uncertify));
            }
            "list" => {
                return parse_client(&mut parser)
                    .map(|options| options.map_or(Command::Help, Command::List));
            }
            "status" => {
                return parse_client(&mut parser)
                    .map(|options| options.map_or(Command::Help, Command::Status));
            }
            "salt-secret" => return parse_salt_secret(&mut parser),
            unknown => return Err(format!("unknown command \"{unknown}\"").into()),
        },
        _ => return Err(argument.unexpected()),
    };
    if parser.next()?.is_some() {
        return Err("only one command or option is permitted".into());
    }
    Ok(command)
}

pub fn execute(command: Command, output: &mut impl Write) -> io::Result<()> {
    match command {
        Command::Help => output.write_all(HELP.as_bytes()),
        Command::Version => writeln!(output, "{NAME} {VERSION}"),
        Command::Daemon(options) => daemon::run(&options).map_err(io::Error::other),
        Command::Prompt(options) => broker::run(&options),
        Command::PromptWindow => dialog::run(),
        Command::Forget(options) => client::forget(&options),
        Command::Keygen(options) => client::keygen(&options, output, &mut io::stderr()),
        Command::KeygenMldsa87P384(options) => {
            client::keygen_mldsa87_p384(&options, output, &mut io::stderr())
        }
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
        assert_eq!(parse(["list", "--help"]).unwrap(), Command::Help);
        assert_eq!(parse(["salt-secret", "--help"]).unwrap(), Command::Help);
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
            })
        );
        assert_eq!(parse(["keygen", "--help"]).unwrap(), Command::Help);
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
        assert_eq!(parse(["import", "--help"]).unwrap(), Command::Help);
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
        assert_eq!(parse(["enroll", "--help"]).unwrap(), Command::Help);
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
        assert_eq!(parse(["export", "--help"]).unwrap(), Command::Help);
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
        assert_eq!(parse(["forget", "--help"]).unwrap(), Command::Help);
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
            assert_eq!(parse(arguments).unwrap(), Command::Help);
        }
    }

    #[test]
    fn missing_command_is_an_error() {
        let error = parse(Vec::<OsString>::new()).unwrap_err();
        assert_eq!(error.to_string(), "a command is necessary");
    }

    #[test]
    fn unknown_command_is_an_error() {
        let error = parse(["unknown"]).unwrap_err();
        assert_eq!(error.to_string(), "unknown command \"unknown\"");
    }

    #[test]
    fn extra_argument_is_an_error() {
        for arguments in [["version", "extra"], ["--version", "--help"], ["-h", "-V"]] {
            assert_eq!(
                parse(arguments).unwrap_err().to_string(),
                "only one command or option is permitted"
            );
        }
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
        assert_eq!(parse(["daemon", "--help"]).unwrap(), Command::Help);
        assert_eq!(parse(["prompt", "--help"]).unwrap(), Command::Help);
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
        assert_eq!(output_of(Command::Help), HELP);
    }

    #[test]
    fn help_text_is_ascii_and_fits_in_79_columns() {
        const MAXIMUM_LINE_LENGTH: usize = 79;
        assert!(HELP.is_ascii());
        assert!(HELP.lines().all(|line| line.len() <= MAXIMUM_LINE_LENGTH));
    }

    #[test]
    fn keygen_types_are_parsed() {
        assert_eq!(
            parse(["keygen", "-t", "mldsa87-p384"]).unwrap(),
            Command::KeygenMldsa87P384(KeygenOptions::default())
        );
        assert_eq!(
            parse(["keygen", "--type", "mldsa44-ed25519", "-C", "work"]).unwrap(),
            Command::Keygen(KeygenOptions {
                comment: Some("work".into()),
                ..KeygenOptions::default()
            })
        );
        assert_eq!(
            parse(["keygen", "--type", "mldsa87-p384", "--help"]).unwrap(),
            Command::Help
        );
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
                Command::KeygenMldsa87P384(KeygenOptions::default())
            );
        }
        assert_eq!(
            parse(["keygen", "-t", "mldsa87-p384", "-t", "mldsa44-ed25519"]).unwrap(),
            Command::Keygen(KeygenOptions::default())
        );
        assert_eq!(
            parse(["keygen", "-t", "rsa"]).unwrap_err().to_string(),
            "unknown key type \"rsa\": give mldsa44-ed25519 or mldsa87-p384"
        );
    }
}
