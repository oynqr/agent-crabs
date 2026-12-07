#![forbid(unsafe_code)]

use std::fs;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex};
use std::thread;

use agent_crabs::agent::message::FAILURE_REPLY;
use agent_crabs::agent::{
    Identities, Request, SignPurpose, read_message, sign_response, write_reply,
};
use agent_crabs::composite::mldsa44_ed25519::Mldsa44Ed25519Seed;
use agent_crabs::composite::{self};
use agent_crabs::key::{self, PublicKey};
use agent_crabs::prompt::Purpose;

const COMMENT: &str = "alice@agent-crabs";
const NAMESPACE: &str = "file";
const IDENTITY: &str = "alice@example.org";
const MESSAGE: &[u8] = b"message for the agent test\n";
const SEED: [u8; composite::mldsa44_ed25519::SEED_LENGTH] =
    [42; composite::mldsa44_ed25519::SEED_LENGTH];

struct Directory(PathBuf);

impl Directory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("agent-crabs-agent-{}", std::process::id()));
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

struct Agent {
    seed: Mldsa44Ed25519Seed,
    identities: Identities,
    purposes: Mutex<Sender<Purpose>>,
}

impl Agent {
    fn serve(&self, mut stream: UnixStream) {
        while let Ok(Some(message)) = read_message(&mut stream) {
            let reply = match Request::parse(&message) {
                Ok(Request::RequestIdentities) => self.identities.answer().to_vec(),
                Ok(Request::Sign { key_blob, data, .. }) => match self.identities.find(key_blob) {
                    Some(_) => {
                        let purpose = SignPurpose::parse(data, key_blob).describe();
                        self.purposes.lock().unwrap().send(purpose).unwrap();
                        let signature = self.seed.sign(data).unwrap();
                        sign_response(&key::signature_blob(
                            composite::mldsa44_ed25519::ALGORITHM,
                            &signature[..],
                        ))
                    }
                    None => FAILURE_REPLY.to_vec(),
                },
                _ => FAILURE_REPLY.to_vec(),
            };
            write_reply(&mut stream, &reply).unwrap();
        }
    }
}

fn start_agent(socket: &Path, purposes: Sender<Purpose>) -> PublicKey {
    let seed = Mldsa44Ed25519Seed::from_bytes(&SEED);
    let public_key = PublicKey::MlDsa44Ed25519(seed.public_key());
    let mut identities = Identities::new();
    identities.push(public_key.clone(), COMMENT).unwrap();
    let agent = Arc::new(Agent {
        seed,
        identities,
        purposes: Mutex::new(purposes),
    });
    let listener = UnixListener::bind(socket).unwrap();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let agent = Arc::clone(&agent);
            thread::spawn(move || agent.serve(stream.unwrap()));
        }
    });
    public_key
}

fn run(program: &str, arguments: &[&str], socket: &Path) -> Output {
    Command::new(program)
        .args(arguments)
        .env("SSH_AUTH_SOCK", socket)
        .output()
        .expect("OpenSSH must be in PATH")
}

fn path_text(path: &Path) -> &str {
    path.to_str().unwrap()
}

#[test]
fn openssh_uses_the_agent_protocol() {
    let directory = Directory::new();
    let socket = directory.path("agent.sock");
    let (purposes, received) = mpsc::channel();
    let public_key = start_agent(&socket, purposes);
    let public_line = public_key.to_openssh_line(COMMENT);
    let public_path = directory.path("key.pub");
    fs::write(&public_path, format!("{public_line}\n")).unwrap();

    let listed = run("ssh-add", &["-L"], &socket);
    assert!(listed.status.success(), "{listed:?}");
    assert_eq!(
        String::from_utf8(listed.stdout).unwrap().trim_end(),
        public_line
    );

    let tested = run("ssh-add", &["-T", path_text(&public_path)], &socket);
    assert!(tested.status.success(), "{tested:?}");
    assert_eq!(received.try_recv().unwrap(), Purpose::Unknown);

    let message_path = directory.path("message");
    fs::write(&message_path, MESSAGE).unwrap();
    let signed = run(
        "ssh-keygen",
        &[
            "-Y",
            "sign",
            "-U",
            "-f",
            path_text(&public_path),
            "-n",
            NAMESPACE,
            path_text(&message_path),
        ],
        &socket,
    );
    assert!(signed.status.success(), "{signed:?}");
    assert_eq!(
        received.try_recv().unwrap(),
        Purpose::Signature {
            namespace: NAMESPACE.into(),
        }
    );

    let allowed_signers = directory.path("allowed_signers");
    fs::write(&allowed_signers, format!("{IDENTITY} {public_line}\n")).unwrap();
    let signature_path = format!("{}.sig", path_text(&message_path));
    let verified = Command::new("ssh-keygen")
        .args([
            "-Y",
            "verify",
            "-f",
            path_text(&allowed_signers),
            "-I",
            IDENTITY,
            "-n",
            NAMESPACE,
            "-s",
            &signature_path,
        ])
        .stdin(fs::File::open(&message_path).unwrap())
        .output()
        .unwrap();
    assert!(verified.status.success(), "{verified:?}");

    let other_key =
        PublicKey::MlDsa44Ed25519(Mldsa44Ed25519Seed::from_bytes(&[1; 64]).public_key());
    let other_path = directory.path("other.pub");
    fs::write(&other_path, other_key.to_openssh_line("other")).unwrap();
    let refused = run("ssh-add", &["-T", path_text(&other_path)], &socket);
    assert!(!refused.status.success());
}
