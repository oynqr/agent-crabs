use std::io::{ErrorKind, Read as _, Write as _};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use agent_crabs::prompt::frame::{read_frame, write_frame};
use agent_crabs::prompt::protocol::{BrokerMessage, PROTOCOL_VERSION, PromptKind, WindowRequest};

const EXECUTABLE: &str = env!("CARGO_BIN_EXE_agent-crabs");
const QT_PLUGIN_PATH: &str = env!("AGENT_CRABS_QT_PLUGIN_PATH");
const STARTUP: Duration = Duration::from_secs(20);

struct Window(Child);

impl Drop for Window {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn window() -> Window {
    let runtime = std::env::temp_dir().join(format!("agent-crabs-window-{}", std::process::id()));
    std::fs::create_dir_all(&runtime).unwrap();
    Window(
        Command::new(EXECUTABLE)
            .arg("prompt-window")
            .env_clear()
            .env("QT_QPA_PLATFORM", "offscreen")
            .env("QT_PLUGIN_PATH", QT_PLUGIN_PATH)
            .env("XDG_RUNTIME_DIR", &runtime)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    )
}

#[test]
fn the_window_reports_that_it_is_visible_and_cannot_be_inspected() {
    let mut window = window();
    let request = WindowRequest {
        id: 7,
        kind: PromptKind::Pin { retries: Some(3) },
        text: "agent-crabs: the program \"ssh\" asks to use a key.".into(),
    };
    let mut stdin = window.0.stdin.take().unwrap();
    write_frame(&mut stdin, &request.encode()).unwrap();
    let mut stdout = window.0.stdout.take().unwrap();
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let _ = sender.send(read_frame(&mut stdout).map(|frame| frame.map(|frame| frame.to_vec())));
    });
    let frame = receiver
        .recv_timeout(STARTUP)
        .expect("the window did not report that it is visible")
        .unwrap()
        .unwrap();
    assert_eq!(
        BrokerMessage::decode(&frame).unwrap(),
        BrokerMessage::Hello {
            version: PROTOCOL_VERSION,
        }
    );
    let error = std::fs::read(format!("/proc/{}/environ", window.0.id())).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::PermissionDenied);
    assert!(window.0.try_wait().unwrap().is_none());
    drop(stdin);
}

#[test]
fn a_bad_request_ends_the_window_without_an_answer() {
    let mut window = window();
    let mut stdin = window.0.stdin.take().unwrap();
    write_frame(&mut stdin, b"\xff\x00").unwrap();
    stdin.flush().unwrap();
    drop(stdin);
    let status = window.0.wait().unwrap();
    assert!(!status.success());
    let mut output = Vec::new();
    window
        .0
        .stdout
        .take()
        .unwrap()
        .read_to_end(&mut output)
        .unwrap();
    assert_eq!(output, Vec::<u8>::new());
}
