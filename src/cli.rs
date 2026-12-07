use std::ffi::OsString;
use std::io::{self, Write};

use clap::builder::PossibleValuesParser;
use clap::error::ErrorKind;
use clap::{
    Arg, ArgAction, CommandFactory as _, FromArgMatches as _, Parser, Subcommand, ValueEnum,
};
use clap_complete::{Generator, Shell};
use clap_complete_nushell::Nushell;

use crate::broker::{self, BrokerOptions};
use crate::client::{
    self, CertifyOptions, ClientOptions, EnrollOptions, ExportOptions, ForgetOptions,
    ImportOptions, KeyOptions, KeygenOptions, SaltCommand, UnenrollOptions,
};
use crate::daemon::{self, DaemonOptions};
use crate::dialog;

use crate::text::NAME;
pub(crate) const VERSION: &str = env!("CARGO_PKG_VERSION");
pub(crate) const HELP_WIDTH: usize = 79;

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

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum Command {
    #[command(
        about = "Create a key that every connected security key can decrypt.",
        long_about = "Create a key that every connected security key can decrypt. Connect two or \
                      more security keys, and touch each security key twice.",
        args_override_self = true
    )]
    Keygen(KeygenOptions),
    #[command(
        about = "Move an OpenSSH private key file into the agent.",
        long_about = "Move an ssh-mldsa44-ed25519 or ssh-mldsa87-p384 OpenSSH private key \
                      file into the agent. The file can't have a passphrase.",
        args_override_self = true
    )]
    Import(ImportOptions),
    #[command(
        about = "Add a security key that can decrypt a key.",
        long_about = "Add a security key that can decrypt <key>. Connect the new security key. \
                      Touch one of the security keys that can already decrypt the key, and then \
                      touch the new security key twice.",
        args_override_self = true
    )]
    Enroll(EnrollOptions),
    #[command(
        about = "Remove a security key from a key.",
        long_about = "Remove <security key> from <key>. Touch one of the other security keys that \
                      can decrypt the key. The command fails for the last security key that can \
                      decrypt the key.",
        args_override_self = true
    )]
    Unenroll(UnenrollOptions),
    #[command(
        about = "Delete a stored key.",
        long_about = "Delete a stored key. Touch one of its security keys. Root doesn't need to \
                      touch a security key.",
        args_override_self = true
    )]
    Delete(KeyOptions),
    #[command(
        about = "Print the key file of a key.",
        long_about = "Print the key file of a key. Touch one of its security keys. Root doesn't \
                      need to touch a security key.",
        args_override_self = true
    )]
    Export(ExportOptions),
    #[command(
        about = "Add an OpenSSH user certificate to a stored key.",
        args_override_self = true
    )]
    Certify(CertifyOptions),
    #[command(
        about = "Delete the certificate of a stored key.",
        args_override_self = true
    )]
    Uncertify(KeyOptions),
    #[command(
        about = "List the keys of the agent and the problems with key files and constraints.",
        long_about = "List each key with its source, its fingerprint, and the security keys that \
                      can decrypt it. The source is declared (in the configuration), stored \
                      (created or imported with agent-crabs), or added (with ssh-add). The \
                      command also reports problems with key files and constraints.",
        args_override_self = true
    )]
    List(ClientOptions),
    #[command(
        about = "Print whether the agent is locked, the number of keys and tickets, and the \
                 state of the salt secret.",
        args_override_self = true
    )]
    Status(ClientOptions),
    #[command(about = "End the tickets of this terminal.")]
    Forget(ForgetOptions),
    #[command(
        about = "Export, import, or generate the salt secret. Only root can run this command.",
        subcommand_value_name = "command",
        args_override_self = true
    )]
    SaltSecret {
        #[command(subcommand)]
        command: SaltCommand,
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
    #[command(name = HELP, about = "Print this help text or the help text of a command.")]
    HelpTopic {
        #[arg(
            value_name = "command",
            help = "The command to print the help text of."
        )]
        command: Option<String>,
    },
    #[command(about = "Start the agent.", hide = true, args_override_self = true)]
    Daemon(DaemonOptions),
    #[command(
        about = "Start the prompt service, which displays the requests of the agent.",
        hide = true,
        args_override_self = true
    )]
    Prompt(BrokerOptions),
    #[command(about = "Display one request in a window.", hide = true)]
    PromptWindow,
    #[command(skip)]
    Help(String),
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
    selected: Option<Command>,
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
    let root = Arguments::command().mut_subcommands(with_help);
    let topics: Vec<String> = root
        .get_subcommands()
        .filter(|subcommand| !subcommand.is_hide_set() && subcommand.get_name() != HELP)
        .map(|subcommand| subcommand.get_name().to_owned())
        .collect();
    root.mut_subcommand(HELP, |help| {
        help.mut_arg("command", |argument| {
            argument.value_parser(PossibleValuesParser::new(topics))
        })
    })
}

fn help_text(topic: Option<String>) -> Result<String, clap::Error> {
    let mut root = command();
    let Some(topic) = topic else {
        return Ok(root.render_help().to_string());
    };
    match root.try_get_matches_from_mut([NAME, topic.as_str(), "--help"]) {
        Err(error) if error.kind() == ErrorKind::DisplayHelp => Ok(error.render().to_string()),
        Err(error) => Err(error),
        Ok(_) => Ok(root.render_help().to_string()),
    }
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
        Some(Command::HelpTopic { command }) => help_text(command).map(Command::Help),
        Some(command) => Ok(command),
        None => Err(root.error(ErrorKind::MissingSubcommand, "a command is required")),
    }
}

pub fn execute(command: Command, output: &mut impl Write) -> io::Result<()> {
    match command {
        Command::Help(text) => output.write_all(text.as_bytes()),
        Command::HelpTopic { command } => {
            output.write_all(help_text(command).map_err(io::Error::other)?.as_bytes())
        }
        Command::Version => writeln!(output, "{NAME} {VERSION}"),
        Command::Completions { shell } => output.write_all(&completion_script(shell)),
        Command::Daemon(options) => daemon::run(&options).map_err(io::Error::other),
        Command::Prompt(options) => broker::run(&options),
        Command::PromptWindow => dialog::run(),
        Command::Forget(options) => client::forget(&options),
        Command::Keygen(options) => client::keygen(&options, output, &mut io::stderr()),
        Command::Import(options) => client::import(&options, output, &mut io::stderr()),
        Command::Enroll(options) => client::enroll(&options, output),
        Command::Unenroll(options) => client::unenroll(&options, output),
        Command::Delete(options) => client::delete(&options, output),
        Command::Export(options) => client::export(&options, output),
        Command::Certify(options) => client::certify(&options, output),
        Command::Uncertify(options) => client::uncertify(&options, output),
        Command::List(options) => client::list(&options, output),
        Command::Status(options) => client::status(&options, output),
        Command::SaltSecret { command } => {
            client::salt_secret(&command, &mut io::stdin().lock(), output)
        }
    }?;
    output.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::NewKeyOptions;
    use crate::daemon::log::Level;
    use crate::daemon::ticket::{TicketOptions, TicketPurpose};
    use crate::manage::KeyAlgorithm;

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
            Command::SaltSecret {
                command: SaltCommand::Export(ClientOptions::default())
            }
        );
        assert_eq!(
            parse(["salt-secret", "import", "--socket", "/run/agent.sock"]).unwrap(),
            Command::SaltSecret {
                command: SaltCommand::Import(socket)
            }
        );
        assert_eq!(
            parse(["salt-secret", "generate"]).unwrap(),
            Command::SaltSecret {
                command: SaltCommand::Generate(ClientOptions::default())
            }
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
                comment: Some("user@example.org".into()),
                algorithm: KeyAlgorithm::MlDsa44Ed25519,
                key: NewKeyOptions {
                    output: Some("/tmp/key.pub".into()),
                    allowed_signers: Some("/tmp/allowed".into()),
                    minimum_devices: 2,
                    user_verification: true,
                    client: ClientOptions {
                        socket: Some("/run/agent.sock".into()),
                    },
                },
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
            Command::Import(ImportOptions {
                path: "/tmp/id".into(),
                comment: None,
                key: NewKeyOptions {
                    minimum_devices: 2,
                    ..NewKeyOptions::default()
                },
            })
        );
        assert_eq!(
            parse(["import", "-C", "work", "/tmp/id"]).unwrap(),
            Command::Import(ImportOptions {
                path: "/tmp/id".into(),
                comment: Some("work".into()),
                key: NewKeyOptions::default(),
            })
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
                key: "SHA256:abc".into(),
                user_verification: true,
                client: ClientOptions::default(),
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
            Command::Unenroll(UnenrollOptions {
                key: "SHA256:abc".into(),
                security_key: "2".into(),
                client: ClientOptions::default(),
            })
        );
        assert!(parse(["unenroll", "SHA256:abc"]).is_err());
        assert!(parse(["unenroll", "a", "b", "c"]).is_err());
        assert_eq!(
            parse(["delete", "--socket", "/tmp/s", "SHA256:abc"]).unwrap(),
            Command::Delete(KeyOptions {
                key: "SHA256:abc".into(),
                client: ClientOptions {
                    socket: Some("/tmp/s".into()),
                },
            })
        );
        assert!(parse(["delete", "-o", "/tmp/k", "SHA256:abc"]).is_err());
        assert_eq!(
            parse(["export", "SHA256:abc", "-o", "/tmp/k"]).unwrap(),
            Command::Export(ExportOptions {
                key: "SHA256:abc".into(),
                output: Some("/tmp/k".into()),
                client: ClientOptions::default(),
            })
        );
        assert!(is_help(&parse(["export", "--help"])));
        assert_eq!(
            parse(["certify", "/tmp/key-cert.pub"]).unwrap(),
            Command::Certify(CertifyOptions {
                path: "/tmp/key-cert.pub".into(),
                client: ClientOptions::default(),
            })
        );
        assert_eq!(
            parse(["uncertify", "SHA256:abc"]).unwrap(),
            Command::Uncertify(KeyOptions {
                key: "SHA256:abc".into(),
                client: ClientOptions::default(),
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
                all: true,
                user: None,
                client: ClientOptions {
                    socket: Some("/run/agent.sock".into()),
                },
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
                all: true,
                user: Some("/run/agent-crabs/alice/agent.sock".into()),
                client: ClientOptions::default(),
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
        let topics: Vec<String> = command()
            .find_subcommand(HELP)
            .and_then(|help| {
                help.get_arguments()
                    .find(|argument| argument.get_id() == "command")
            })
            .map_or_else(Vec::new, |argument| {
                argument
                    .get_possible_values()
                    .iter()
                    .map(|value| value.get_name().to_owned())
                    .collect()
            });
        assert_eq!(visible, topics);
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
