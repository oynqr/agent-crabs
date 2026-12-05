#![forbid(unsafe_code)]

use std::io::{self, Write};
use std::process::ExitCode;

use agent_crabs::cli;

const USAGE_ERROR: u8 = 2;

fn main() -> ExitCode {
    let command = match cli::parse(std::env::args_os().skip(1)) {
        Ok(command) => command,
        Err(error) => {
            let _ = write!(io::stderr(), "{}: {error}\n\n{}", cli::NAME, cli::HELP);
            return ExitCode::from(USAGE_ERROR);
        }
    };
    match cli::execute(command, &mut io::stdout().lock()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let _ = writeln!(io::stderr(), "{}: {error}", cli::NAME);
            ExitCode::FAILURE
        }
    }
}
