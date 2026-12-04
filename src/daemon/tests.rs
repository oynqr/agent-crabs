use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::Write as _;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::activation::{SocketIndices, socket_indices};
use super::first_path;
use super::keys::{self, KeySource, KeyStore, LoadedKey, StoredKey};
use super::log::{Level, journal_line};
use super::peer::{Peer, ROOT_UID, SocketKind, is_permitted, socket_owner};
use super::salt::{self, SALT_SECRET_NAME, SaltSource};
use super::server::{Daemon, SignRequest, Signer};
use super::workers::Workers;
use crate::agent::message::{FAILURE_REPLY, REQUEST_IDENTITIES, SIGN_REQUEST, SIGN_RESPONSE};
use crate::composite::CompositeSeed;
use crate::key::PublicKey;
use crate::keyfile::{
    Credential, HmacSecretOutput, KeyFile, NewKeyFile, RP_ID, SECRET_LENGTH, SaltSecret, WrapFlags,
};
use crate::prompt::{BrokerRegistry, Purpose};
use crate::sshsig::{self, HashAlgorithm};
use crate::wire::{Reader, Writer as _};

const SK_KEY: &str = include_str!("../../tests/data/openssh/sshkey-ed25519_sk1");
const PLAINTEXT_KEY: &str = include_str!("../../tests/data/openssh/sshkey-mldsa44_ed25519_1");
const SALT: [u8; SECRET_LENGTH] = [0x11; SECRET_LENGTH];
const OTHER_SALT: [u8; SECRET_LENGTH] = [0x22; SECRET_LENGTH];
const DEVICE_OUTPUT: [u8; SECRET_LENGTH] = [0x44; SECRET_LENGTH];
const FAKE_SIGNATURE: &[u8] = b"signature blob";

struct Directory(PathBuf);

impl Directory {
    fn new() -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "agent-crabs-daemon-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn subdirectory(&self, name: &str) -> PathBuf {
        let path = self.path(name);
        fs::create_dir_all(&path).unwrap();
        path
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn key_file(salt_secret: &SaltSecret, seed_byte: u8, comment: &str) -> KeyFile {
    let new = NewKeyFile::new(salt_secret).unwrap();
    let pending = new.prepare_wrap(salt_secret).unwrap();
    let credential = Credential {
        rp_id: RP_ID.into(),
        credential_id: vec![seed_byte; 64].into(),
        flags: WrapFlags::new(false, false),
        aaguid: [1; 16],
        label: "Test Key".into(),
    };
    new.finish(
        &CompositeSeed::from_bytes(&[seed_byte; 64]),
        comment,
        vec![(
            credential,
            pending,
            HmacSecretOutput::from_bytes(&DEVICE_OUTPUT),
        )],
    )
    .unwrap()
}

fn current_uid() -> u32 {
    rustix::process::getuid().as_raw()
}

#[test]
fn socket_names_select_the_sockets() {
    assert_eq!(
        socket_indices("agent:prompt").unwrap(),
        SocketIndices {
            agent: 0,
            prompt: 1
        }
    );
    assert_eq!(
        socket_indices("prompt:agent").unwrap(),
        SocketIndices {
            agent: 1,
            prompt: 0
        }
    );
    for names in [
        "",
        "agent",
        "prompt",
        "agent:agent",
        "agent:prompt:prompt",
        "agent:prompt:other",
        "agent::prompt",
    ] {
        assert!(socket_indices(names).is_err(), "{names}");
    }
}

#[test]
fn only_the_owner_and_root_use_the_agent_socket() {
    let owner = 1000;
    assert!(is_permitted(SocketKind::Agent, owner, owner));
    assert!(is_permitted(SocketKind::Agent, owner, ROOT_UID));
    assert!(!is_permitted(SocketKind::Agent, owner, owner + 1));
    assert!(is_permitted(SocketKind::Prompt, owner, owner));
    assert!(!is_permitted(SocketKind::Prompt, owner, ROOT_UID));
    assert!(!is_permitted(SocketKind::Prompt, owner, owner + 1));
}

#[test]
fn peers_and_socket_owners_are_found() {
    let (first, _second) = UnixStream::pair().unwrap();
    let peer = Peer::of(&first).unwrap();
    assert_eq!(peer.pid, std::process::id());
    assert_eq!(peer.uid, current_uid());
    let directory = Directory::new();
    let listener = UnixListener::bind(directory.path("socket")).unwrap();
    assert_eq!(socket_owner(&listener).unwrap(), current_uid());
    let (unnamed, _) = UnixStream::pair().unwrap();
    drop(unnamed);
}

#[test]
fn the_first_path_of_a_list_is_used() {
    assert_eq!(
        first_path(OsStr::new("/var/lib/a:/var/lib/b")),
        Some(PathBuf::from("/var/lib/a"))
    );
    assert_eq!(
        first_path(OsStr::new("/var/lib/a")),
        Some(PathBuf::from("/var/lib/a"))
    );
    assert_eq!(first_path(OsStr::new("")), None);
    assert_eq!(first_path(OsStr::new(":/b")), None);
}

#[test]
fn journal_lines_have_a_priority_and_no_control_characters() {
    assert_eq!(
        journal_line(
            Level::Warning,
            format_args!("key {}", "a\nb\x1b[1m\u{202e}c")
        ),
        "<4>key a?b?[1m?c\n"
    );
    assert_eq!(Level::from_name("debug"), Some(Level::Debug));
    assert_eq!(Level::from_name("loud"), None);
}

#[test]
fn the_salt_secret_is_generated_once_and_then_read() {
    let directory = Directory::new();
    let state = directory.subdirectory("state");
    let (generated, source) = salt::load(None, &state, true).unwrap();
    assert_eq!(source, SaltSource::Generated);
    let metadata = fs::metadata(state.join(SALT_SECRET_NAME)).unwrap();
    assert_eq!(metadata.permissions().mode() & 0o777, 0o400);
    assert_eq!(metadata.len(), SECRET_LENGTH as u64);
    let (stored, source) = salt::load(None, &state, true).unwrap();
    assert_eq!(source, SaltSource::Stored);
    assert_eq!(stored.as_bytes(), generated.as_bytes());

    let credentials = directory.subdirectory("credentials");
    let (stored_again, source) = salt::load(Some(&credentials), &state, true).unwrap();
    assert_eq!(source, SaltSource::Stored);
    assert_eq!(stored_again.as_bytes(), generated.as_bytes());
    fs::write(credentials.join(SALT_SECRET_NAME), SALT).unwrap();
    let (declared, source) = salt::load(Some(&credentials), &state, true).unwrap();
    assert_eq!(source, SaltSource::Declared);
    assert_eq!(declared.as_bytes(), &SALT);
}

#[test]
fn a_salt_secret_of_the_wrong_length_is_an_error() {
    let directory = Directory::new();
    let state = directory.subdirectory("state");
    fs::write(state.join(SALT_SECRET_NAME), &SALT[1..]).unwrap();
    assert!(salt::load(None, &state, true).is_err());
    fs::remove_file(state.join(SALT_SECRET_NAME)).unwrap();
    fs::create_dir(state.join(SALT_SECRET_NAME)).unwrap();
    assert!(salt::load(None, &state, true).is_err());
    fs::remove_dir(state.join(SALT_SECRET_NAME)).unwrap();
    std::os::unix::fs::symlink(directory.path("elsewhere"), state.join(SALT_SECRET_NAME)).unwrap();
    fs::write(directory.path("elsewhere"), SALT).unwrap();
    assert!(salt::load(None, &state, true).is_err());
}

#[test]
fn no_salt_secret_is_made_for_declared_keys() {
    let directory = Directory::new();
    let state = directory.subdirectory("state");
    assert!(salt::load(None, &state, false).is_err());
    assert!(!state.join(SALT_SECRET_NAME).exists());
}

#[test]
fn fifos_and_links_are_not_read_as_keys() {
    let salt_secret = SaltSecret::from_bytes(&SALT);
    let directory = Directory::new();
    let state = directory.subdirectory("state");
    let key_directory = directory.subdirectory("state/keys");
    let status = std::process::Command::new("mkfifo")
        .arg(key_directory.join("fifo.key"))
        .status()
        .unwrap();
    assert!(status.success());
    let target = directory.path("target.key");
    write_key(
        &directory.0,
        "target.key",
        &key_file(&salt_secret, 1, "linked"),
    );
    std::os::unix::fs::symlink(&target, key_directory.join("link.key")).unwrap();
    let (store, problems) = keys::load(None, &state, &salt_secret.id());
    assert_eq!(store.keys().len(), 0);
    assert_eq!(problems.len(), 2, "{problems:?}");
}

fn write_key(directory: &Path, name: &str, file: &KeyFile) {
    fs::write(directory.join(name), file.to_armored()).unwrap();
}

#[test]
fn keys_are_loaded_from_the_state_and_the_credentials() {
    let salt_secret = SaltSecret::from_bytes(&SALT);
    let other_salt_secret = SaltSecret::from_bytes(&OTHER_SALT);
    let directory = Directory::new();
    let state = directory.subdirectory("state");
    let key_directory = directory.subdirectory("state/keys");
    let credentials = directory.subdirectory("credentials");

    let declared = key_file(&salt_secret, 1, "declared");
    write_key(&credentials, "key-0", &declared);
    write_key(&key_directory, "a.key", &declared);
    write_key(&key_directory, "b.key", &key_file(&salt_secret, 2, "state"));
    write_key(
        &key_directory,
        ".c.key.0123.tmp",
        &key_file(&salt_secret, 3, "hidden"),
    );
    write_key(
        &key_directory,
        "d.txt",
        &key_file(&salt_secret, 4, "other suffix"),
    );
    write_key(
        &key_directory,
        "e.key",
        &key_file(&other_salt_secret, 5, "other salt"),
    );
    fs::write(key_directory.join("f.key"), "not a key").unwrap();
    let mut large = File::create(key_directory.join("g.key")).unwrap();
    large
        .write_all(&vec![
            b'x';
            usize::try_from(keys::MAXIMUM_KEY_FILE_LENGTH).unwrap()
                + 1
        ])
        .unwrap();
    fs::write(credentials.join("sk-0"), SK_KEY).unwrap();
    fs::write(credentials.join("sk-1"), PLAINTEXT_KEY).unwrap();
    fs::write(credentials.join("salt-secret"), SALT).unwrap();

    let (store, problems) = keys::load(Some(&credentials), &state, &salt_secret.id());
    let loaded: Vec<(&str, KeySource)> = store
        .keys()
        .iter()
        .map(|key| (key.comment.as_str(), key.source))
        .collect();
    assert_eq!(
        loaded,
        [
            ("declared", KeySource::Declared),
            (
                crate::openssh_key::parse(SK_KEY).unwrap().comment.as_str(),
                KeySource::Declared
            ),
            ("state", KeySource::State),
        ]
    );
    assert!(matches!(store.keys()[1].stored, StoredKey::Sk(_)));
    assert_eq!(problems.len(), 5, "{problems:?}");
    for name in ["sk-1", "a.key", "e.key", "f.key", "g.key"] {
        assert!(
            problems.iter().any(|problem| problem.contains(name)),
            "{name}: {problems:?}"
        );
    }
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("salt secret"))
    );
    assert!(problems.iter().any(|problem| problem.contains("plaintext")));
}

#[test]
fn missing_key_directories_are_not_problems() {
    let directory = Directory::new();
    let state = directory.subdirectory("state");
    let (store, problems) = keys::load(None, &state, &[0; 16]);
    assert_eq!(store.keys().len(), 0);
    assert_eq!(problems.len(), 0);
    let (_, problems) = keys::load(Some(&directory.path("absent")), &state, &[0; 16]);
    assert_eq!(problems.len(), 1);
}

#[derive(Default)]
struct RecordingSigner {
    purposes: Mutex<Vec<Purpose>>,
}

impl Signer for Arc<RecordingSigner> {
    fn sign(&self, request: &SignRequest<'_>) -> Option<Vec<u8>> {
        self.purposes
            .lock()
            .unwrap()
            .push(request.purpose.describe());
        Some(FAKE_SIGNATURE.to_vec())
    }
}

fn sk_key(application: &str) -> LoadedKey {
    let parsed = crate::openssh_key::parse(SK_KEY).unwrap();
    let PublicKey::SkEd25519 { key, .. } = parsed.public_key else {
        panic!("the test key is not an sk key");
    };
    LoadedKey {
        stored: StoredKey::Sk(keys::SkKey {
            application: application.into(),
            flags: 1,
            key_handle: vec![1, 2, 3].into(),
        }),
        public_key: PublicKey::SkEd25519 {
            key,
            application: application.into(),
        },
        comment: application.into(),
        source: KeySource::Declared,
        path: PathBuf::new(),
    }
}

fn sign_message(key: &PublicKey, data: &[u8]) -> Vec<u8> {
    let mut message = vec![SIGN_REQUEST];
    message.put_string(&key.to_blob());
    message.put_string(data);
    message.put_u32(0);
    message
}

#[test]
fn the_daemon_answers_and_checks_sign_requests() {
    let mut store = KeyStore::default();
    let web = sk_key("https://example.org");
    let web_key = web.public_key.clone();
    store.push(web).unwrap();
    let signer = Arc::new(RecordingSigner::default());
    let daemon = Daemon::new(
        current_uid(),
        store,
        BrokerRegistry::new(),
        Box::new(Arc::clone(&signer)),
    );
    let peer = Peer {
        pid: 1,
        uid: current_uid(),
        gid: 0,
    };

    let answer = daemon.dispatch(&[REQUEST_IDENTITIES], peer, None);
    assert_eq!(&answer[..], daemon_answer(&daemon));

    let unknown = sign_message(&web_key, b"arbitrary data");
    assert_eq!(&daemon.dispatch(&unknown, peer, None)[..], FAILURE_REPLY);
    assert!(signer.purposes.lock().unwrap().is_empty());

    let data = sshsig::signed_data_for_message("git", HashAlgorithm::Sha512, b"commit");
    let reply = daemon.dispatch(&sign_message(&web_key, &data), peer, None);
    let mut reader = Reader::new(&reply[4..]);
    assert_eq!(reader.u8(), Ok(SIGN_RESPONSE));
    assert_eq!(reader.string(), Ok(FAKE_SIGNATURE));
    assert_eq!(
        *signer.purposes.lock().unwrap(),
        [Purpose::Signature {
            namespace: "git".into()
        }]
    );

    let absent = PublicKey::Ed25519([3; 32]);
    assert_eq!(
        &daemon.dispatch(&sign_message(&absent, &data), peer, None)[..],
        FAILURE_REPLY
    );
    assert_eq!(&daemon.dispatch(&[22], peer, None)[..], FAILURE_REPLY);
    assert_eq!(&daemon.dispatch(&[], peer, None)[..], FAILURE_REPLY);
}

fn daemon_answer(daemon: &Daemon) -> Vec<u8> {
    let mut store = KeyStore::default();
    store.push(sk_key("https://example.org")).unwrap();
    assert_eq!(daemon.owner(), current_uid());
    store.identities().answer().to_vec()
}

#[test]
fn ssh_keys_skip_the_websafe_check() {
    let mut store = KeyStore::default();
    let ssh = sk_key("ssh:");
    let ssh_key = ssh.public_key.clone();
    store.push(ssh).unwrap();
    let signer = Arc::new(RecordingSigner::default());
    let daemon = Daemon::new(
        current_uid(),
        store,
        BrokerRegistry::new(),
        Box::new(Arc::clone(&signer)),
    );
    let peer = Peer {
        pid: 1,
        uid: current_uid(),
        gid: 0,
    };
    let reply = daemon.dispatch(&sign_message(&ssh_key, b"arbitrary data"), peer, None);
    assert_ne!(&reply[..], FAILURE_REPLY);
    assert_eq!(*signer.purposes.lock().unwrap(), [Purpose::Unknown]);
}

#[test]
fn bound_sockets_are_private() {
    let directory = Directory::new();
    let listeners = super::activation::bind(
        &directory.path("agent.sock"),
        &directory.path("prompt.sock"),
    )
    .unwrap();
    for name in ["agent.sock", "prompt.sock"] {
        let metadata = fs::metadata(directory.path(name)).unwrap();
        assert_eq!(metadata.mode() & 0o777, 0o600);
    }
    assert_eq!(socket_owner(&listeners.prompt).unwrap(), current_uid());
}

#[test]
fn workers_are_used_again() {
    let workers = Workers::new("test-worker", 2, Duration::from_secs(5));
    let (sender, receiver) = std::sync::mpsc::channel();
    for _ in 0..3 {
        let first_sender = sender.clone();
        workers
            .execute(Box::new(move || {
                first_sender.send(std::thread::current().id()).unwrap();
            }))
            .unwrap();
        let first = receiver.recv().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while workers.waiting() == 0 {
            assert!(Instant::now() < deadline);
            std::thread::yield_now();
        }
        let second_sender = sender.clone();
        workers
            .execute(Box::new(move || {
                second_sender.send(std::thread::current().id()).unwrap();
            }))
            .unwrap();
        assert_eq!(receiver.recv().unwrap(), first);
    }
}

#[test]
fn waiting_workers_are_limited_and_end_when_idle() {
    let workers = Workers::new("test-worker", 2, Duration::from_millis(200));
    let barrier = Arc::new(std::sync::Barrier::new(5));
    for _ in 0..4 {
        let barrier = Arc::clone(&barrier);
        workers
            .execute(Box::new(move || {
                barrier.wait();
            }))
            .unwrap();
    }
    barrier.wait();
    let deadline = Instant::now() + Duration::from_secs(5);
    while workers.waiting() < 2 {
        assert!(Instant::now() < deadline);
        std::thread::yield_now();
    }
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(workers.waiting(), 2);
    while workers.waiting() > 0 {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(10));
    }
}
