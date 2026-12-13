#![forbid(unsafe_code)]

use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::thread;
use std::time::{Duration, Instant};

use agent_crabs::composite::mldsa44_ed25519::ALGORITHM;
use agent_crabs::prompt::protocol::{KeyDescription, TicketUse};
use agent_crabs::prompt::{Answer, BrokerRegistry, Prompt, PromptKind, Purpose};
use agent_crabs::requester::Requester;
use zeroize::Zeroizing;

const EXECUTABLE_VARIABLE: &str = "AGENT_CRABS_EXECUTABLE";
const DIRECTORY_VARIABLE: &str = "AGENT_CRABS_DESKTOP_DIRECTORY";
const SOCKET_NAME: &str = "prompt.sock";
const PROGRESS_NAME: &str = "progress";
const START_PREFIX: &str = "start-";
const CLOSE_PREFIX: &str = "close-";
const NOTICES_STEP: &str = "notices";
const NOTICES: usize = 2;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(60);
const STEP_TIMEOUT: Duration = Duration::from_secs(300);
const ANSWER_TIMEOUT: Duration = Duration::from_secs(120);
const POLL: Duration = Duration::from_millis(50);
const PIN: &[u8] = b"2468";

struct Broker(Child);

impl Drop for Broker {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Step {
    kind: PromptKind,
    program: &'static str,
    expected: Answer,
}

fn steps() -> Vec<Step> {
    let pin = || Answer::Pin(Zeroizing::new(PIN.to_vec()));
    vec![
        Step {
            kind: PromptKind::Pin { retries: Some(3) },
            program: "alpha",
            expected: pin(),
        },
        Step {
            kind: PromptKind::Confirm,
            program: "india",
            expected: Answer::Cancelled,
        },
        Step {
            kind: PromptKind::Pin { retries: None },
            program: "bravo",
            expected: Answer::Cancelled,
        },
        Step {
            kind: PromptKind::Confirm,
            program: "charlie",
            expected: Answer::Approved,
        },
        Step {
            kind: PromptKind::Confirm,
            program: "delta",
            expected: Answer::Denied,
        },
        Step {
            kind: PromptKind::Notice {
                text: "The key was used.".into(),
            },
            program: "echo",
            expected: Answer::Approved,
        },
        Step {
            kind: PromptKind::Touch,
            program: "foxtrot",
            expected: Answer::Cancelled,
        },
        Step {
            kind: PromptKind::NoDevice {
                labels: vec!["blue".into()],
            },
            program: "golf",
            expected: Answer::Cancelled,
        },
        Step {
            kind: PromptKind::Pin { retries: Some(2) },
            program: "hotel",
            expected: pin(),
        },
    ]
}

fn prompt(step: &Step) -> Prompt {
    Prompt {
        id: 0,
        kind: step.kind.clone(),
        key: KeyDescription {
            comment: "desktop test key".into(),
            fingerprint: "SHA256:desktop".into(),
            algorithm: ALGORITHM.into(),
        },
        requester: Requester {
            comm: step.program.into(),
            argv: vec![step.program.into()],
            ..Requester::default()
        },
        purpose: Purpose::Signature {
            namespace: "git".into(),
        },
        forwarded_via: Vec::new(),
    }
}

fn report(directory: &Path, line: &str) {
    let mut progress = OpenOptions::new()
        .create(true)
        .append(true)
        .open(directory.join(PROGRESS_NAME))
        .unwrap();
    writeln!(progress, "{line}").unwrap();
}

fn wait_for(path: &Path, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while !path.exists() {
        assert!(
            Instant::now() < deadline,
            "{} did not appear",
            path.display()
        );
        thread::sleep(POLL);
    }
}

fn connect_broker(directory: &Path) -> (Broker, std::sync::Arc<BrokerRegistry>) {
    let executable = PathBuf::from(std::env::var_os(EXECUTABLE_VARIABLE).unwrap());
    let socket = directory.join(SOCKET_NAME);
    let listener = UnixListener::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    let broker = Broker(
        Command::new(executable)
            .arg("prompt")
            .arg("--socket")
            .arg(&socket)
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + CONNECT_TIMEOUT;
    let stream = loop {
        if let Ok((stream, _)) = listener.accept() {
            break stream;
        }
        assert!(Instant::now() < deadline, "the broker did not connect");
        thread::sleep(POLL);
    };
    stream.set_nonblocking(false).unwrap();
    let registry = BrokerRegistry::new();
    registry
        .register(stream, Instant::now() + CONNECT_TIMEOUT)
        .unwrap();
    (broker, registry)
}

fn ticket_use() -> TicketUse {
    TicketUse {
        key: KeyDescription {
            comment: "notice".into(),
            fingerprint: "SHA256:notice".into(),
            algorithm: ALGORITHM.into(),
        },
        requester: Requester {
            comm: "golf".into(),
            argv: vec!["golf".into()],
            ..Requester::default()
        },
        purpose: Purpose::Signature {
            namespace: "git".into(),
        },
    }
}

#[test]
#[ignore = "needs a Plasma session, run in the vm-window check"]
fn the_desktop_window_maps_keys_to_answers() {
    let directory = PathBuf::from(std::env::var_os(DIRECTORY_VARIABLE).unwrap());
    let socket = directory.join(SOCKET_NAME);
    let (_broker, registry) = connect_broker(&directory);
    for (number, step) in steps().iter().enumerate() {
        wait_for(
            &directory.join(format!("{START_PREFIX}{number}")),
            STEP_TIMEOUT,
        );
        report(&directory, &format!("open {number}"));
        let close = directory.join(format!("{CLOSE_PREFIX}{number}"));
        let deadline = Instant::now() + ANSWER_TIMEOUT;
        let mut pending = registry.open_prompt(prompt(step));
        let answer = loop {
            if let Some(answer) = pending.answer_before((Instant::now() + POLL).min(deadline)) {
                break answer;
            }
            if close.exists() {
                drop(pending);
                break Answer::Cancelled;
            }
            assert!(Instant::now() < deadline, "step {number} had no answer");
        };
        assert_eq!(answer, step.expected, "step {number} ({})", step.program);
        report(&directory, &format!("answered {number}"));
    }
    fs::remove_file(&socket).unwrap();
}

#[test]
#[ignore = "needs a Plasma session, run in the vm-window check"]
fn the_notice_updates_show_on_the_desktop() {
    let directory = PathBuf::from(std::env::var_os(DIRECTORY_VARIABLE).unwrap());
    let (_broker, registry) = connect_broker(&directory);
    wait_for(
        &directory.join(format!("{START_PREFIX}{NOTICES_STEP}")),
        STEP_TIMEOUT,
    );
    for _ in 0..NOTICES {
        registry.ticket_used(ticket_use());
    }
    report(&directory, &format!("sent {NOTICES_STEP}"));
    wait_for(
        &directory.join(format!("{CLOSE_PREFIX}{NOTICES_STEP}")),
        STEP_TIMEOUT,
    );
    fs::remove_file(directory.join(SOCKET_NAME)).unwrap();
}
