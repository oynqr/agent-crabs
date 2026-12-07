#![forbid(unsafe_code)]

use std::fs;
use std::io::{Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use agent_crabs::composite::mldsa44_ed25519::Mldsa44Ed25519Seed;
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
        &Mldsa44Ed25519Seed::from_bytes(&[9; 64]),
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
    assert!(log.contains("keys: 1"), "{log}");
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

const MAXIMUM_CONNECTIONS: usize = 128;
const MINIMUM_IDLE_TIME: Duration = Duration::from_secs(1);
const REQUEST_IDENTITIES: [u8; 5] = [0, 0, 0, 1, 11];
const IDENTITIES_ANSWER: u8 = 12;

fn wait_for_socket(socket: &Path) {
    let deadline = Instant::now() + START_TIMEOUT;
    while !socket.exists() {
        assert!(
            Instant::now() < deadline,
            "the daemon did not make its socket"
        );
        thread::sleep(POLL_INTERVAL);
    }
}

fn activate(directory: &Directory, state: &Path, sockets: &[(&str, &str)]) -> Command {
    let mut command = Command::new("systemd-socket-activate");
    let names: Vec<&str> = sockets.iter().map(|(name, _)| *name).collect();
    for (_, file) in sockets {
        command.arg("--listen").arg(directory.path(file));
    }
    command
        .arg(format!("--fdname={}", names.join(":")))
        .arg(format!("--setenv=STATE_DIRECTORY={}", state.display()))
        .args([EXECUTABLE, "daemon", "--log-level", "debug"])
        .env_remove("CREDENTIALS_DIRECTORY")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    command
}

#[test]
fn activated_sockets_are_found_by_their_names() {
    let directory = Directory::new("activate");
    let state = directory.path("state");
    fs::create_dir(&state).unwrap();
    let child = activate(
        &directory,
        &state,
        &[("prompt", "prompt.sock"), ("agent", "agent.sock")],
    )
    .spawn()
    .expect("systemd-socket-activate must be in PATH");
    let _daemon = Daemon(child);
    let listed = wait_for_listing(&directory.path("agent.sock"));
    assert_eq!(listed.status.code(), Some(1), "{listed:?}");
    assert!(state.join("salt-secret").exists());
    let mut prompt = UnixStream::connect(directory.path("prompt.sock")).unwrap();
    prompt.set_read_timeout(Some(START_TIMEOUT)).unwrap();
    prompt.write_all(&REQUEST_IDENTITIES).unwrap();
    let mut answer = Vec::new();
    let _ = prompt.read_to_end(&mut answer);
    assert_ne!(answer.get(4), Some(&IDENTITIES_ANSWER));
}

#[test]
fn extra_activated_sockets_are_refused() {
    let directory = Directory::new("extra");
    let state = directory.path("state");
    fs::create_dir(&state).unwrap();
    let child = activate(
        &directory,
        &state,
        &[
            ("agent", "agent.sock"),
            ("prompt", "prompt.sock"),
            ("extra", "extra.sock"),
        ],
    )
    .spawn()
    .expect("systemd-socket-activate must be in PATH");
    let socket = directory.path("agent.sock");
    wait_for_socket(&socket);
    let _trigger = UnixStream::connect(&socket).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
    assert!(
        String::from_utf8(output.stderr).unwrap().contains("extra"),
        "the error must name the sockets"
    );
}

#[test]
fn sockets_for_another_process_are_refused() {
    let directory = Directory::new("pid");
    let output = Command::new(EXECUTABLE)
        .args(["daemon", "--state-directory"])
        .arg(directory.path("state"))
        .env("LISTEN_PID", "1")
        .env("LISTEN_FDS", "2")
        .env("LISTEN_FDNAMES", "agent:prompt")
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .contains("another process")
    );
}

#[test]
fn the_daemon_cannot_be_inspected_by_other_processes() {
    let directory = Directory::new("dumpable");
    let state = directory.path("state");
    fs::create_dir(&state).unwrap();
    let daemon = start(&directory, &state);
    wait_for_socket(&directory.path("agent.sock"));
    let environment = fs::read(format!("/proc/{}/environ", daemon.0.id()));
    assert_eq!(
        environment.map_err(|error| error.kind()),
        Err(std::io::ErrorKind::PermissionDenied)
    );
}

#[test]
fn idle_connections_do_not_lock_out_new_clients() {
    let directory = Directory::new("idle");
    let state = directory.path("state");
    fs::create_dir(&state).unwrap();
    let _daemon = start(&directory, &state);
    let socket = directory.path("agent.sock");
    wait_for_socket(&socket);
    let idle: Vec<UnixStream> = (0..MAXIMUM_CONNECTIONS + 8)
        .map(|_| UnixStream::connect(&socket).unwrap())
        .collect();
    thread::sleep(MINIMUM_IDLE_TIME + Duration::from_millis(200));
    let mut client = UnixStream::connect(&socket).unwrap();
    client.set_read_timeout(Some(START_TIMEOUT)).unwrap();
    client.write_all(&REQUEST_IDENTITIES).unwrap();
    let mut answer = [0; 9];
    client.read_exact(&mut answer).unwrap();
    assert_eq!(answer[4], IDENTITIES_ANSWER);
    drop(idle);
}

const SK_PRIVATE_KEY: &str = include_str!("data/openssh/sshkey-ed25519_sk1");
const PLAINTEXT_PRIVATE_KEY: &str = include_str!("data/openssh/sshkey-mldsa44_ed25519_1");
const ASKPASS_SCRIPT: &str = "#!/bin/sh\necho 'lock password'\n";
const PRIVATE_MODE: u32 = 0o600;
const SCRIPT_MODE: u32 = 0o700;
const SK_ALGORITHM: &str = "sk-ssh-ed25519@openssh.com";
const LIFETIME_WAIT: Duration = Duration::from_millis(1500);

fn private_file(directory: &Directory, name: &str, text: &str) -> PathBuf {
    let path = directory.path(name);
    fs::write(&path, text).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(PRIVATE_MODE)).unwrap();
    path
}

fn ssh_add_askpass(socket: &Path, askpass: &Path, arguments: &[&str]) -> Output {
    Command::new("ssh-add")
        .args(arguments)
        .env("SSH_AUTH_SOCK", socket)
        .env("DISPLAY", ":0")
        .env("SSH_ASKPASS", askpass)
        .env("SSH_ASKPASS_REQUIRE", "force")
        .stdin(Stdio::null())
        .output()
        .expect("ssh-add must be in PATH")
}

#[test]
fn ssh_add_manages_security_keys() {
    let directory = Directory::new("manage");
    let state = directory.path("state");
    fs::create_dir(&state).unwrap();
    let _daemon = start(&directory, &state);
    let socket = directory.path("agent.sock");
    wait_for_socket(&socket);
    let sk = private_file(&directory, "sk", SK_PRIVATE_KEY);
    let sk = sk.to_str().unwrap();
    let askpass = directory.path("askpass");
    fs::write(&askpass, ASKPASS_SCRIPT).unwrap();
    fs::set_permissions(&askpass, fs::Permissions::from_mode(SCRIPT_MODE)).unwrap();

    let added = ssh_add(&socket, &[sk]);
    assert!(added.status.success(), "{added:?}");
    let listed = ssh_add(&socket, &["-L"]);
    assert!(
        String::from_utf8(listed.stdout)
            .unwrap()
            .starts_with(SK_ALGORITHM),
        "{:?}",
        listed.stderr
    );

    let locked = ssh_add_askpass(&socket, &askpass, &["-x"]);
    assert!(locked.status.success(), "{locked:?}");
    assert_eq!(ssh_add(&socket, &["-L"]).status.code(), Some(1));
    let unlocked = ssh_add_askpass(&socket, &askpass, &["-X"]);
    assert!(unlocked.status.success(), "{unlocked:?}");
    assert!(ssh_add(&socket, &["-L"]).status.success());

    let removed = ssh_add(&socket, &["-d", sk]);
    assert!(removed.status.success(), "{removed:?}");
    assert_eq!(ssh_add(&socket, &["-L"]).status.code(), Some(1));

    let limited = ssh_add(&socket, &["-t", "1", sk]);
    assert!(limited.status.success(), "{limited:?}");
    assert!(ssh_add(&socket, &["-L"]).status.success());
    thread::sleep(LIFETIME_WAIT);
    assert_eq!(ssh_add(&socket, &["-L"]).status.code(), Some(1));

    let plaintext = private_file(&directory, "plaintext", PLAINTEXT_PRIVATE_KEY);
    let refused = ssh_add(&socket, &[plaintext.to_str().unwrap()]);
    assert!(!refused.status.success(), "{refused:?}");
    assert_eq!(ssh_add(&socket, &["-L"]).status.code(), Some(1));
}

const CERTIFICATE_ALGORITHM: &str = "sk-ssh-ed25519-cert-v01@openssh.com";

fn ssh_keygen(arguments: &[&str]) {
    let generated = Command::new("ssh-keygen")
        .args(arguments)
        .stdin(Stdio::null())
        .output()
        .expect("ssh-keygen must be in PATH");
    assert!(generated.status.success(), "{generated:?}");
}

#[test]
fn ssh_add_adds_security_key_certificates() {
    let directory = Directory::new("certificate");
    let state = directory.path("state");
    fs::create_dir(&state).unwrap();
    let _daemon = start(&directory, &state);
    let socket = directory.path("agent.sock");
    wait_for_socket(&socket);
    let sk = private_file(&directory, "sk", SK_PRIVATE_KEY);
    let sk = sk.to_str().unwrap();
    let public = directory.path("sk.pub");
    let derived = Command::new("ssh-keygen")
        .args(["-y", "-f", sk])
        .stdin(Stdio::null())
        .output()
        .expect("ssh-keygen must be in PATH");
    assert!(derived.status.success(), "{derived:?}");
    fs::write(&public, &derived.stdout).unwrap();
    let authority = directory.path("ca");
    let authority = authority.to_str().unwrap();
    ssh_keygen(&["-q", "-t", "ed25519", "-N", "", "-f", authority]);
    ssh_keygen(&[
        "-q",
        "-s",
        authority,
        "-I",
        "test",
        "-n",
        "alice",
        public.to_str().unwrap(),
    ]);
    let certificate = fs::read_to_string(directory.path("sk-cert.pub")).unwrap();

    let added = ssh_add(&socket, &[sk]);
    assert!(added.status.success(), "{added:?}");
    assert!(
        String::from_utf8_lossy(&added.stderr).contains("Certificate added"),
        "{added:?}"
    );
    let listed = String::from_utf8(ssh_add(&socket, &["-L"]).stdout).unwrap();
    let certificate_blob = certificate.split_whitespace().nth(1).unwrap();
    assert!(
        listed
            .lines()
            .any(|line| line.starts_with(CERTIFICATE_ALGORITHM)
                && line.split_whitespace().nth(1) == Some(certificate_blob)),
        "{listed}"
    );
    assert!(
        listed.lines().any(|line| line.starts_with(SK_ALGORITHM)),
        "{listed}"
    );
    let removed = ssh_add(&socket, &["-d", sk]);
    assert!(removed.status.success(), "{removed:?}");
    assert_eq!(ssh_add(&socket, &["-L"]).status.code(), Some(1));
}

#[test]
fn certify_adds_a_certificate_of_openssh_to_a_key() {
    let directory = Directory::new("certify");
    let state = directory.path("state");
    fs::create_dir_all(state.join("keys")).unwrap();
    fs::write(state.join("salt-secret"), SALT).unwrap();
    let file = key_file(&SaltSecret::from_bytes(&SALT));
    fs::write(state.join("keys/test.key"), file.to_armored()).unwrap();
    let public_key = PublicKey::MlDsa44Ed25519(file.public_key().clone());
    let public_path = directory.path("key.pub");
    fs::write(&public_path, public_key.to_openssh_line(COMMENT) + "\n").unwrap();
    let authority = directory.path("ca");
    let authority = authority.to_str().unwrap();
    ssh_keygen(&["-q", "-t", "ed25519", "-N", "", "-f", authority]);
    ssh_keygen(&[
        "-q",
        "-s",
        authority,
        "-I",
        "test",
        "-n",
        "alice",
        public_path.to_str().unwrap(),
    ]);
    let certificate_path = directory.path("key-cert.pub");
    let certificate = fs::read_to_string(&certificate_path).unwrap();
    let certificate_blob = certificate.split_whitespace().nth(1).unwrap().to_owned();

    let _daemon = start(&directory, &state);
    let socket = directory.path("agent.sock");
    assert!(wait_for_listing(&socket).status.success());
    let socket_text = socket.to_str().unwrap();
    let certified = Command::new(EXECUTABLE)
        .args([
            "certify",
            "--socket",
            socket_text,
            certificate_path.to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(certified.status.success(), "{certified:?}");
    assert!(state.join("keys/test-cert.pub").exists());
    let listed = String::from_utf8(ssh_add(&socket, &["-L"]).stdout).unwrap();
    assert!(
        listed
            .lines()
            .any(|line| line.split_whitespace().nth(1) == Some(certificate_blob.as_str())),
        "{listed}"
    );
    assert_eq!(listed.lines().count(), 2, "{listed}");

    let uncertified = Command::new(EXECUTABLE)
        .args([
            "uncertify",
            "--socket",
            socket_text,
            &public_key.fingerprint().to_string(),
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(uncertified.status.success(), "{uncertified:?}");
    assert!(!state.join("keys/test-cert.pub").exists());
    let listed = String::from_utf8(ssh_add(&socket, &["-L"]).stdout).unwrap();
    assert_eq!(listed.lines().count(), 1, "{listed}");
}
