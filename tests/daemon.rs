use std::fs;
use std::io::Read as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use agent_crabs::composite::CompositeSeed;
use agent_crabs::key::PublicKey;
use agent_crabs::keyfile::{
    Credential, HmacSecretOutput, KeyFile, NewKeyFile, RP_ID, SECRET_LENGTH, SaltSecret, WrapFlags,
};

const EXECUTABLE: &str = env!("CARGO_BIN_EXE_agent-crabs");
const SALT: [u8; SECRET_LENGTH] = [0x33; SECRET_LENGTH];
const DEVICE_OUTPUT: [u8; SECRET_LENGTH] = [0x44; SECRET_LENGTH];
const COMMENT: &str = "alice@daemon-test";
const START_TIMEOUT: Duration = Duration::from_secs(10);
const POLL_INTERVAL: Duration = Duration::from_millis(20);

struct Directory(PathBuf);

impl Directory {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("agent-crabs-daemon-{name}-{}", std::process::id()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn key_file(salt_secret: &SaltSecret) -> KeyFile {
    let new = NewKeyFile::new(salt_secret).unwrap();
    let pending = new.prepare_wrap(salt_secret).unwrap();
    let credential = Credential {
        rp_id: RP_ID.into(),
        credential_id: vec![9; 64].into(),
        flags: WrapFlags::new(false, false),
        aaguid: [1; 16],
        label: "Test Key".into(),
    };
    new.finish(
        &CompositeSeed::from_bytes(&[9; 64]),
        COMMENT,
        vec![(
            credential,
            pending,
            HmacSecretOutput::from_bytes(&DEVICE_OUTPUT),
        )],
    )
    .unwrap()
}

fn start(directory: &Directory, state: &Path) -> Daemon {
    let child = Command::new(EXECUTABLE)
        .arg("daemon")
        .arg("--agent-socket")
        .arg(directory.path("agent.sock"))
        .arg("--prompt-socket")
        .arg(directory.path("prompt.sock"))
        .arg("--state-directory")
        .arg(state)
        .arg("--log-level")
        .arg("debug")
        .env_remove("LISTEN_FDS")
        .env_remove("CREDENTIALS_DIRECTORY")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    Daemon(child)
}

fn ssh_add(socket: &Path, arguments: &[&str]) -> Output {
    Command::new("ssh-add")
        .args(arguments)
        .env("SSH_AUTH_SOCK", socket)
        .output()
        .expect("ssh-add must be in PATH")
}

fn wait_for_listing(socket: &Path) -> Output {
    let deadline = Instant::now() + START_TIMEOUT;
    while !socket.exists() {
        assert!(
            Instant::now() < deadline,
            "the daemon did not make its socket"
        );
        thread::sleep(POLL_INTERVAL);
    }
    ssh_add(socket, &["-L"])
}

#[test]
fn the_daemon_lists_its_keys_to_openssh() {
    let directory = Directory::new("list");
    let state = directory.path("state");
    fs::create_dir_all(state.join("keys")).unwrap();
    fs::write(state.join("salt-secret"), SALT).unwrap();
    let file = key_file(&SaltSecret::from_bytes(&SALT));
    fs::write(state.join("keys/test.key"), file.to_armored()).unwrap();
    let public_key = PublicKey::MlDsa44Ed25519(file.public_key().clone());
    let public_path = directory.path("key.pub");
    fs::write(&public_path, public_key.to_openssh_line(COMMENT)).unwrap();

    let mut daemon = start(&directory, &state);
    let socket = directory.path("agent.sock");
    let listed = wait_for_listing(&socket);
    assert!(listed.status.success(), "{listed:?}");
    assert_eq!(
        String::from_utf8(listed.stdout).unwrap().trim_end(),
        public_key.to_openssh_line(COMMENT)
    );
    let mode = fs::metadata(&socket).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);

    let start = Instant::now();
    let tested = ssh_add(&socket, &["-T", public_path.to_str().unwrap()]);
    assert!(!tested.status.success());
    assert!(start.elapsed() < START_TIMEOUT);

    daemon.0.kill().unwrap();
    daemon.0.wait().unwrap();
    let mut log = String::new();
    daemon
        .0
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut log)
        .unwrap();
    assert!(log.contains("started for uid"), "{log}");
    assert!(log.contains("1 keys"), "{log}");
    assert!(log.contains("<4>refused to sign"), "{log}");
}

#[test]
fn the_daemon_makes_a_salt_secret_and_needs_both_sockets() {
    let directory = Directory::new("salt");
    let state = directory.path("state");
    fs::create_dir(&state).unwrap();
    let _daemon = start(&directory, &state);
    let listed = wait_for_listing(&directory.path("agent.sock"));
    assert!(!listed.status.success());
    assert_eq!(listed.status.code(), Some(1));
    let secret = fs::metadata(state.join("salt-secret")).unwrap();
    assert_eq!(secret.len(), SECRET_LENGTH as u64);

    let output = Command::new(EXECUTABLE)
        .args(["daemon", "--agent-socket", "/nonexistent/agent.sock"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .contains("--prompt-socket")
    );
}
