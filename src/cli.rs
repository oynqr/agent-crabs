use std::ffi::OsString;
use std::io::{self, Write};

use crate::broker::{self, BrokerOptions};
use crate::daemon::{self, DaemonOptions, log::Level};
use crate::dialog;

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

Without the two socket options, the daemon command uses the sockets that it
gets from systemd.

Options of the prompt command:
  --socket <path>            Connect to the prompt socket at this path. The
                             default is /run/agent-crabs/<user>/prompt.sock.
";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Help,
    Version,
    Daemon(DaemonOptions),
    Prompt(BrokerOptions),
    PromptWindow,
}

pub const MAXIMUM_WAIT_SECONDS: u64 = 3600;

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
    }?;
    output.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
