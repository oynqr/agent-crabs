use std::ffi::OsString;
use std::io::{self, Write};

pub const NAME: &str = env!("CARGO_PKG_NAME");
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub const HELP: &str = "\
Usage: agent-crabs <command>

agent-crabs is an SSH agent. It keeps post-quantum SSH keys encrypted.
A FIDO2 security key is necessary to decrypt a key.

Commands:
  version        Show the version.
  help           Show this help text.

Options:
  -h, --help     Show this help text.
  -V, --version  Show the version.
";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    Help,
    Version,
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
