#![forbid(unsafe_code)]

use std::process::Command;

const EXECUTABLE: &str = env!("CARGO_BIN_EXE_agent-crabs");
const USAGE_ERROR: i32 = 2;
const COMPLETION_BASH: &str = "COMPLETION_BASH";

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
    assert!(error.starts_with("error: unrecognized subcommand 'unknown'"));
    assert!(error.contains("Usage: agent-crabs"));
}

const SHELLS: [&str; 6] = ["bash", "elvish", "fish", "nushell", "powershell", "zsh"];
const HIDDEN_COMMANDS: [&str; 3] = ["prompt-window", "prompt", "daemon"];

fn completion_script(shell: &str) -> String {
    let output = Command::new(EXECUTABLE)
        .args(["completions", shell])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{shell}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn every_shell_has_a_completion_script_without_hidden_commands() {
    for shell in SHELLS {
        let script = completion_script(shell);
        assert!(script.contains("keygen"), "{shell}");
        let words: Vec<&str> = script
            .split(|character: char| {
                !(character.is_ascii_alphanumeric() || character == '-' || character == '_')
            })
            .collect();
        for hidden in HIDDEN_COMMANDS {
            assert!(!words.contains(&hidden), "{shell} offers {hidden}");
        }
    }
}

fn bash_completions(words: &[&str]) -> Vec<String> {
    let quoted: Vec<String> = words.iter().map(|word| format!("'{word}'")).collect();
    let program = format!(
        "eval \"$SCRIPT\"; COMP_WORDS=({}); COMP_CWORD={}; COMP_LINE=\"${{COMP_WORDS[*]}}\"; \
         COMP_POINT=${{#COMP_LINE}}; \
         function=$(complete -p agent-crabs); function=${{function#*-F }}; function=${{function%% *}}; \
         \"$function\" agent-crabs \"${{COMP_WORDS[COMP_CWORD]}}\" \"${{COMP_WORDS[COMP_CWORD-1]}}\"; \
         printf '%s\\n' \"${{COMPREPLY[@]}}\"",
        quoted.join(" "),
        words.len() - 1
    );
    let bash = std::env::var(COMPLETION_BASH)
        .expect("COMPLETION_BASH must name a bash with programmable completion");
    let output = Command::new(bash)
        .args(["-c", &program])
        .env("SCRIPT", completion_script("bash"))
        .output()
        .unwrap();
    assert!(output.status.success(), "{words:?}");
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect()
}

#[test]
fn bash_completes_commands_options_and_values() {
    let commands = bash_completions(&["agent-crabs", ""]);
    assert!(commands.iter().any(|word| word == "keygen"), "{commands:?}");
    assert!(
        !commands.iter().any(|word| word == "daemon"),
        "{commands:?}"
    );
    for (words, expected) in [
        (&["agent-crabs", "keygen", "--ty"][..], "--type"),
        (&["agent-crabs", "keygen", "--type", ""][..], "mldsa87-p384"),
        (&["agent-crabs", "salt-secret", ""][..], "generate"),
        (
            &["agent-crabs", "salt-secret", "export", "--so"][..],
            "--socket",
        ),
        (&["agent-crabs", "completions", ""][..], "nushell"),
    ] {
        let offered = bash_completions(words);
        assert!(
            offered.iter().any(|word| word == expected),
            "{words:?}: {offered:?}"
        );
    }
}

#[test]
fn missing_command_is_a_usage_error() {
    let output = Command::new(EXECUTABLE).output().unwrap();
    assert_eq!(output.status.code(), Some(USAGE_ERROR));
}
