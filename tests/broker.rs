#![forbid(unsafe_code)]

use std::fs;
use std::io::{ErrorKind, Read as _};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const EXECUTABLE: &str = env!("CARGO_BIN_EXE_agent-crabs");
const TIMEOUT: Duration = Duration::from_secs(5);
const POLL: Duration = Duration::from_millis(10);
const HEADER_LENGTH: usize = 4;

struct Directory(PathBuf);

impl Directory {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("agent-crabs-broker-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Broker(Child);

impl Drop for Broker {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn the_prompt_broker_cannot_be_inspected_by_other_processes() {
    let directory = Directory::new("dumpable");
    let socket = directory.0.join("prompt.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    let broker = Broker(
        Command::new(EXECUTABLE)
            .arg("prompt")
            .arg("--socket")
            .arg(&socket)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + TIMEOUT;
    let mut stream = loop {
        if let Ok((stream, _)) = listener.accept() {
            break stream;
        }
        assert!(Instant::now() < deadline);
        thread::sleep(POLL);
    };
    stream.set_nonblocking(false).unwrap();
    let mut header = [0; HEADER_LENGTH];
    stream.read_exact(&mut header).unwrap();
    let error = fs::read(format!("/proc/{}/environ", broker.0.id())).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::PermissionDenied);
}
