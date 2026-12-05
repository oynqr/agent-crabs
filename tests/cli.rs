#![forbid(unsafe_code)]

use std::process::Command;

const EXECUTABLE: &str = env!("CARGO_BIN_EXE_agent-crabs");
const USAGE_ERROR: i32 = 2;

#[test]
fn version_prints_name_and_version() {
    let output = Command::new(EXECUTABLE).arg("version").output().unwrap();
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        format!("agent-crabs {}\n", env!("CARGO_PKG_VERSION"))
    );
    assert_eq!(String::from_utf8(output.stderr).unwrap(), "");
}

#[test]
fn help_succeeds() {
    let output = Command::new(EXECUTABLE).arg("--help").output().unwrap();
    assert!(output.status.success());
    assert!(
        String::from_utf8(output.stdout)
            .unwrap()
            .starts_with("Usage: agent-crabs")
    );
}

#[test]
fn unknown_command_is_a_usage_error() {
    let output = Command::new(EXECUTABLE).arg("unknown").output().unwrap();
    assert_eq!(output.status.code(), Some(USAGE_ERROR));
    assert_eq!(String::from_utf8(output.stdout).unwrap(), "");
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.starts_with("agent-crabs: unknown command \"unknown\""));
    assert!(error.contains("Usage: agent-crabs"));
}

#[test]
fn missing_command_is_a_usage_error() {
    let output = Command::new(EXECUTABLE).output().unwrap();
    assert_eq!(output.status.code(), Some(USAGE_ERROR));
}
