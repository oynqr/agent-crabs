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
use super::enroll::{AddRequest, Added, CreateRequest, Created, NewSecret, ProveRequest};
use super::first_path;
use super::keys::StoredAlgorithm;
use super::keys::{self, KeyConstraints, KeySource, KeyStore, LoadedKey, StoredKey};
use super::lock::{AgentLock, FAILURE_DELAY_STEP, LockError};
use super::log::{Level, journal_line};
use super::manage::{ManageError, Management};
use super::peer::{Peer, ROOT_UID, SocketKind, is_permitted, socket_owner};
use super::salt::{self, SALT_SECRET_NAME, SaltCell, SaltSource};
use super::server::{Daemon, Forget, SignRequest, Signer};
use super::session::{
    BindError, BindOutcome, MAXIMUM_HOST_KEY_LENGTH, MAXIMUM_SESSION_BINDS,
    MAXIMUM_SESSION_ID_LENGTH, Session, UNVERIFIED_HOST,
};
use super::workers::Workers;
use crate::agent::add::{
    CONSTRAIN_CONFIRM, CONSTRAIN_EXTENSION, CONSTRAIN_LIFETIME, MAXIMUM_KEY_HANDLE_LENGTH,
    SK_PROVIDER_EXTENSION,
};
use crate::agent::message::{
    ADD_ID_CONSTRAINED, ADD_IDENTITY, EXTENSION, EXTENSION_FAILURE_REPLY, EXTENSION_RESPONSE,
    FAILURE_REPLY, IDENTITIES_ANSWER, LENGTH_PREFIX_LENGTH, LOCK, REMOVE_ALL_IDENTITIES,
    REMOVE_IDENTITY, REQUEST_IDENTITIES, SIGN_REQUEST, SIGN_RESPONSE, SUCCESS, SUCCESS_REPLY,
    UNLOCK,
};
use crate::client::forget_message;
use crate::composite::mldsa44_ed25519::Mldsa44Ed25519Seed;
use crate::composite::mldsa87_p384::Mldsa87P384Secret;
use crate::key::{PublicKey, SK_ED25519_ALGORITHM};
use crate::keyfile::{AnyKeyFile, KeyFileOf, Mldsa87P384Algorithm, Mldsa87P384KeyFile};
use crate::keyfile::{
    Credential, HmacSecretOutput, KeyFile, NewKeyFile, RP_ID, SECRET_LENGTH, SaltSecret, WrapFlags,
};
use crate::manage::{
    self, DELETE_EXTENSION, ENROLL_EXTENSION, EXPORT_EXTENSION, IMPORT_EXTENSION, KEYGEN_EXTENSION,
    KeyAlgorithm, LIST_EXTENSION, Outcome, SALT_EXPORT_EXTENSION, SALT_GENERATE_EXTENSION,
    SALT_IMPORT_EXTENSION, STATUS_EXTENSION, SaltOrigin, UNENROLL_EXTENSION,
};
use crate::openssh_key::{self, PrivateKey};
use crate::prompt::{BrokerRegistry, Purpose};
use crate::requester::ProcessStat;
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
        &Mldsa44Ed25519Seed::from_bytes(&[seed_byte; 64]),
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
    for problem in &problems {
        assert!(problem.ends_with('.'), "{problem}");
        assert!(!problem.ends_with(".."), "{problem}");
        assert!(!problem.contains("os error"), "{problem}");
    }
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
    confirmed: Mutex<Vec<bool>>,
    chains: Mutex<Vec<Vec<String>>>,
}

impl Signer for Arc<RecordingSigner> {
    fn sign(&self, request: &SignRequest<'_>) -> Option<Vec<u8>> {
        self.purposes
            .lock()
            .unwrap()
            .push(request.purpose.describe());
        self.confirmed
            .lock()
            .unwrap()
            .push(request.key.constraints.confirm);
        self.chains
            .lock()
            .unwrap()
            .push(request.forwarded_via.clone());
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
        constraints: KeyConstraints::default(),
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
    let workers = Workers::new("test-worker", 1, Duration::from_secs(5));
    let (sender, receiver) = std::sync::mpsc::channel();
    let mut ids = Vec::new();
    for _ in 0..4 {
        let job_sender = sender.clone();
        workers
            .execute(Box::new(move || {
                job_sender.send(std::thread::current().id()).unwrap();
            }))
            .unwrap();
        ids.push(receiver.recv().unwrap());
        let deadline = Instant::now() + Duration::from_secs(5);
        while workers.waiting() == 0 {
            assert!(Instant::now() < deadline);
            std::thread::yield_now();
        }
    }
    assert!(ids.iter().all(|id| *id == ids[0]));
}

#[test]
fn waiting_workers_are_limited_and_end_when_idle() {
    let workers = Workers::new("test-worker", 2, Duration::from_secs(2));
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
    let deadline = Instant::now() + Duration::from_secs(10);
    while workers.waiting() > 0 {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(10));
    }
}

const TEST_APPLICATION: &str = "ssh:";
const LOCK_PASSPHRASE: &[u8] = b"correct horse";

fn sk_public_key(seed: u8) -> PublicKey {
    PublicKey::SkEd25519 {
        key: [seed; 32],
        application: TEST_APPLICATION.into(),
    }
}

fn add_message(key: &PublicKey, comment: &str, constraints: &[u8]) -> Vec<u8> {
    let PublicKey::SkEd25519 { key, application } = key else {
        panic!("the test key is not an sk key");
    };
    let mut message = vec![ADD_ID_CONSTRAINED];
    message.put_str(SK_ED25519_ALGORITHM);
    message.put_string(key);
    message.put_str(application);
    message.put_u8(1);
    message.put_string(b"handle");
    message.put_string(&[]);
    message.put_str(comment);
    message.extend_from_slice(constraints);
    message
}

fn provider_constraint(provider: &str) -> Vec<u8> {
    let mut constraint = vec![CONSTRAIN_EXTENSION];
    constraint.put_str(SK_PROVIDER_EXTENSION);
    constraint.put_str(provider);
    constraint
}

fn listed(daemon: &Daemon, peer: Peer) -> Vec<String> {
    let answer = daemon.dispatch(&[REQUEST_IDENTITIES], peer, None);
    let mut reader = Reader::new(&answer[4..]);
    assert_eq!(reader.u8(), Ok(IDENTITIES_ANSWER));
    let count = reader.u32().unwrap();
    (0..count)
        .map(|_| {
            reader.string().unwrap();
            reader.str().unwrap().to_owned()
        })
        .collect()
}

fn peer() -> Peer {
    Peer {
        pid: 1,
        uid: current_uid(),
        gid: 0,
    }
}

fn managed_daemon() -> (Arc<Daemon>, Arc<RecordingSigner>) {
    let mut store = KeyStore::default();
    store.push(sk_key(TEST_APPLICATION)).unwrap();
    let signer = Arc::new(RecordingSigner::default());
    let daemon = Daemon::new(
        current_uid(),
        store,
        BrokerRegistry::new(),
        Box::new(Arc::clone(&signer)),
    );
    (daemon, signer)
}

fn passphrase_message(message_type: u8, passphrase: &[u8]) -> Vec<u8> {
    let mut message = vec![message_type];
    message.put_string(passphrase);
    message
}

#[test]
fn security_keys_are_added_and_removed() {
    let (daemon, _) = managed_daemon();
    let peer = peer();
    let added = sk_public_key(4);
    let message = add_message(&added, "added", &provider_constraint("internal"));
    assert_eq!(&daemon.dispatch(&message, peer, None)[..], SUCCESS_REPLY);
    assert_eq!(listed(&daemon, peer), [TEST_APPLICATION, "added"]);

    let again = add_message(&added, "renamed", &provider_constraint("Internal"));
    assert_eq!(&daemon.dispatch(&again, peer, None)[..], SUCCESS_REPLY);
    assert_eq!(listed(&daemon, peer), [TEST_APPLICATION, "renamed"]);

    let mut remove = vec![REMOVE_IDENTITY];
    remove.put_string(&added.to_blob());
    assert_eq!(&daemon.dispatch(&remove, peer, None)[..], SUCCESS_REPLY);
    assert_eq!(&daemon.dispatch(&remove, peer, None)[..], FAILURE_REPLY);
    assert_eq!(listed(&daemon, peer), [TEST_APPLICATION]);

    let declared = sk_key(TEST_APPLICATION).public_key;
    let mut remove_declared = vec![REMOVE_IDENTITY];
    remove_declared.put_string(&declared.to_blob());
    assert_eq!(
        &daemon.dispatch(&remove_declared, peer, None)[..],
        SUCCESS_REPLY
    );
    assert_eq!(listed(&daemon, peer).len(), 0);
    assert_eq!(
        &daemon.dispatch(&sign_message(&declared, b"data"), peer, None)[..],
        FAILURE_REPLY
    );

    assert_eq!(&daemon.dispatch(&message, peer, None)[..], SUCCESS_REPLY);
    assert_eq!(
        &daemon.dispatch(&[REMOVE_ALL_IDENTITIES], peer, None)[..],
        SUCCESS_REPLY
    );
    assert_eq!(listed(&daemon, peer).len(), 0);
}

#[test]
fn only_internal_security_keys_can_be_added() {
    let (daemon, _) = managed_daemon();
    let peer = peer();
    let key = sk_public_key(5);
    let refused = [
        add_message(&key, "provider", &provider_constraint("/tmp/provider.so")),
        add_message(&key, "unknown", &[7]),
        add_message(&key, "twice", &[CONSTRAIN_CONFIRM, CONSTRAIN_CONFIRM]),
        add_message(&key, "lifetime", &[CONSTRAIN_LIFETIME, 0, 0]),
        add_message(&key, "destination", &{
            let mut constraint = vec![CONSTRAIN_EXTENSION];
            constraint.put_str("restrict-destination-v00@openssh.com");
            constraint.put_string(&[]);
            constraint
        }),
    ];
    for message in refused {
        assert_eq!(&daemon.dispatch(&message, peer, None)[..], FAILURE_REPLY);
    }

    let plaintext = crate::openssh_key::parse(PLAINTEXT_KEY).unwrap();
    let mut add_plaintext = vec![ADD_IDENTITY];
    add_plaintext.put_str(plaintext.public_key.algorithm());
    add_plaintext.put_string(&[0; 64]);
    assert_eq!(
        &daemon.dispatch(&add_plaintext, peer, None)[..],
        FAILURE_REPLY
    );

    let mut add_ed25519 = vec![ADD_IDENTITY];
    add_ed25519.put_str("ssh-ed25519");
    add_ed25519.put_string(&[1; 32]);
    assert_eq!(
        &daemon.dispatch(&add_ed25519, peer, None)[..],
        FAILURE_REPLY
    );
    assert_eq!(listed(&daemon, peer), [TEST_APPLICATION]);
}

#[test]
fn keys_with_a_lifetime_expire() {
    let (daemon, _) = managed_daemon();
    let peer = peer();
    let short = add_message(
        &sk_public_key(6),
        "short",
        &[CONSTRAIN_LIFETIME, 0, 0, 0, 0],
    );
    let long = add_message(
        &sk_public_key(7),
        "long",
        &[CONSTRAIN_LIFETIME, 0, 0, 0, 100],
    );
    assert_eq!(&daemon.dispatch(&short, peer, None)[..], SUCCESS_REPLY);
    assert_eq!(&daemon.dispatch(&long, peer, None)[..], SUCCESS_REPLY);
    assert_eq!(listed(&daemon, peer), [TEST_APPLICATION, "long"]);
    assert_eq!(daemon.key_count(), 2);
}

#[test]
fn declared_security_keys_keep_their_key_handle_when_added_again() {
    let mut store = KeyStore::default();
    store.push(sk_key(TEST_APPLICATION)).unwrap();
    let now = Instant::now();
    let mut added = sk_key(TEST_APPLICATION);
    added.stored = StoredKey::Sk(keys::SkKey {
        application: TEST_APPLICATION.into(),
        flags: 1,
        key_handle: vec![9; 4].into(),
    });
    added.source = KeySource::Runtime;
    added.comment = "added".into();
    added.constraints = KeyConstraints {
        confirm: true,
        expires: Some(now),
        ..KeyConstraints::default()
    };
    store.add(added).unwrap();
    let key = Arc::clone(&store.keys()[0]);
    let StoredKey::Sk(stored) = &key.stored else {
        panic!("the key is not an sk key");
    };
    assert_eq!(&stored.key_handle[..], [1, 2, 3]);
    assert_eq!(key.source, KeySource::Declared);
    assert_eq!(key.comment, TEST_APPLICATION);
    assert!(key.constraints.confirm);

    store.expire(now);
    assert_eq!(store.keys().len(), 0);
    assert!(!store.needs_expiry(now));
    let mut again = sk_key(TEST_APPLICATION);
    again.source = KeySource::Runtime;
    store.add(again).unwrap();
    assert_eq!(store.keys().len(), 1);
    assert_eq!(store.keys()[0].source, KeySource::Declared);
}

#[test]
fn long_key_handles_are_refused() {
    let (daemon, _) = managed_daemon();
    let PublicKey::SkEd25519 { key, application } = sk_public_key(9) else {
        panic!("the test key is not an sk key");
    };
    for (length, reply) in [
        (MAXIMUM_KEY_HANDLE_LENGTH, SUCCESS_REPLY),
        (MAXIMUM_KEY_HANDLE_LENGTH + 1, FAILURE_REPLY),
    ] {
        let mut message = vec![ADD_IDENTITY];
        message.put_str(SK_ED25519_ALGORITHM);
        message.put_string(&key);
        message.put_str(&application);
        message.put_u8(1);
        message.put_string(&vec![1; length]);
        message.put_string(&[]);
        message.put_str("long");
        message.extend_from_slice(&provider_constraint("internal"));
        message[0] = ADD_ID_CONSTRAINED;
        assert_eq!(&daemon.dispatch(&message, peer(), None)[..], reply);
    }
}

#[test]
fn confirm_keys_are_marked() {
    let (daemon, signer) = managed_daemon();
    let peer = peer();
    let key = sk_public_key(8);
    let message = add_message(&key, "confirm", &[CONSTRAIN_CONFIRM]);
    assert_eq!(&daemon.dispatch(&message, peer, None)[..], SUCCESS_REPLY);
    let data = sshsig::signed_data_for_message("git", HashAlgorithm::Sha512, b"commit");
    let reply = daemon.dispatch(&sign_message(&key, &data), peer, None);
    assert_eq!(reply[4], SIGN_RESPONSE);
    assert_eq!(*signer.confirmed.lock().unwrap(), [true]);
}

#[test]
fn a_locked_agent_lists_nothing_and_signs_nothing() {
    let (daemon, signer) = managed_daemon();
    let peer = peer();
    let declared = sk_key(TEST_APPLICATION).public_key;
    let data = sshsig::signed_data_for_message("git", HashAlgorithm::Sha512, b"commit");
    let lock = passphrase_message(LOCK, LOCK_PASSPHRASE);
    let unlock = passphrase_message(UNLOCK, LOCK_PASSPHRASE);

    assert_eq!(&daemon.dispatch(&unlock, peer, None)[..], FAILURE_REPLY);
    assert_eq!(
        &daemon.dispatch(&passphrase_message(LOCK, b""), peer, None)[..],
        FAILURE_REPLY
    );
    assert_eq!(&daemon.dispatch(&lock, peer, None)[..], SUCCESS_REPLY);
    assert_eq!(listed(&daemon, peer).len(), 0);
    assert_eq!(&daemon.dispatch(&lock, peer, None)[..], FAILURE_REPLY);
    assert_eq!(
        &daemon.dispatch(&sign_message(&declared, &data), peer, None)[..],
        FAILURE_REPLY
    );
    let add = add_message(&sk_public_key(9), "locked", &[]);
    assert_eq!(&daemon.dispatch(&add, peer, None)[..], FAILURE_REPLY);
    assert_eq!(
        &daemon.dispatch(&[REMOVE_ALL_IDENTITIES], peer, None)[..],
        FAILURE_REPLY
    );
    assert_eq!(signer.purposes.lock().unwrap().len(), 0);

    let start = Instant::now();
    let wrong = passphrase_message(UNLOCK, b"wrong");
    assert_eq!(&daemon.dispatch(&wrong, peer, None)[..], FAILURE_REPLY);
    assert!(start.elapsed() >= FAILURE_DELAY_STEP);
    assert_eq!(&daemon.dispatch(&unlock, peer, None)[..], SUCCESS_REPLY);
    assert_eq!(listed(&daemon, peer), [TEST_APPLICATION]);
    let reply = daemon.dispatch(&sign_message(&declared, &data), peer, None);
    assert_eq!(reply[4], SIGN_RESPONSE);
}

#[test]
fn failed_unlocks_slow_down_every_connection() {
    let lock = AgentLock::default();
    lock.lock(LOCK_PASSPHRASE).unwrap();
    assert_eq!(
        lock.unlock(b"wrong"),
        Err(LockError::WrongPassphrase(FAILURE_DELAY_STEP))
    );
    let start = Instant::now();
    assert_eq!(
        lock.unlock(b"wrong"),
        Err(LockError::WrongPassphrase(FAILURE_DELAY_STEP * 2))
    );
    assert!(start.elapsed() >= FAILURE_DELAY_STEP / 2);
    let start = Instant::now();
    assert_eq!(lock.unlock(LOCK_PASSPHRASE), Ok(()));
    assert!(start.elapsed() >= FAILURE_DELAY_STEP);
    assert!(!lock.is_locked());
    assert_eq!(lock.unlock(LOCK_PASSPHRASE), Err(LockError::NotLocked));
    lock.lock(b"other").unwrap();
    assert_eq!(lock.unlock(b"other"), Ok(()));
}

const HOST_SEED: [u8; 32] = [0x21; 32];
const OTHER_HOST_SEED: [u8; 32] = [0x22; 32];

fn host_key(seed: &[u8; 32]) -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(seed)
}

fn bind_contents(seed: &[u8; 32], session_id: &[u8], forwarded: bool) -> Vec<u8> {
    use ed25519_dalek::Signer as _;
    let key = host_key(seed);
    let blob = PublicKey::Ed25519(key.verifying_key().to_bytes()).to_blob();
    let signature = crate::key::signature_blob(
        crate::key::ED25519_ALGORITHM,
        &key.sign(session_id).to_bytes(),
    );
    let mut contents = Vec::new();
    contents.put_string(&blob);
    contents.put_string(session_id);
    contents.put_string(&signature);
    contents.put_u8(u8::from(forwarded));
    contents
}

fn extension_message(name: &str, contents: &[u8]) -> Vec<u8> {
    let mut message = vec![EXTENSION];
    message.put_str(name);
    message.extend_from_slice(contents);
    message
}

#[test]
fn session_binds_follow_the_openssh_rules() {
    let mut session = Session::default();
    let first = bind_contents(&HOST_SEED, b"first", true);
    assert_eq!(session.bind(&first).unwrap().0, BindOutcome::Recorded);
    assert_eq!(
        session.bind(&first).unwrap().0,
        BindOutcome::AlreadyRecorded
    );
    let other_key = bind_contents(&OTHER_HOST_SEED, b"first", true);
    assert_eq!(
        session.bind(&other_key).err(),
        Some(BindError::OtherHostKey)
    );
    let second = bind_contents(&OTHER_HOST_SEED, b"second", false);
    assert_eq!(session.bind(&second).unwrap().0, BindOutcome::Recorded);
    let third = bind_contents(&HOST_SEED, b"third", true);
    assert_eq!(
        session.bind(&third).err(),
        Some(BindError::AfterAuthentication)
    );
    assert_eq!(session.binds().len(), 2);
    assert!(session.forwarding_seen());
    assert!(session.bind_failed());
}

#[test]
fn failed_binds_are_remembered() {
    let mut session = Session::default();
    assert!(!session.bind_attempted());
    let mut forged = bind_contents(&HOST_SEED, b"session", true);
    let signature_byte = forged.len() - 2;
    forged[signature_byte] ^= 1;
    assert_eq!(session.bind(&forged).err(), Some(BindError::Signature));
    assert!(session.bind_attempted());
    assert!(session.bind_failed());
    assert!(session.forwarding_seen());
    assert_eq!(session.binds().len(), 0);

    let mut long = Session::default();
    let long_id = [1; MAXIMUM_SESSION_ID_LENGTH + 1];
    assert_eq!(
        long.bind(&bind_contents(&HOST_SEED, &long_id, false)).err(),
        Some(BindError::SessionIdTooLong)
    );
    assert!(Session::default().bind(&[0, 0]).is_err());
}

#[test]
fn long_host_keys_are_refused_before_parsing() {
    let mut contents = Vec::new();
    contents.put_string(&vec![0; MAXIMUM_HOST_KEY_LENGTH + 1]);
    contents.put_string(b"session");
    contents.put_string(&[]);
    contents.put_u8(0);
    assert_eq!(
        Session::default().bind(&contents).err(),
        Some(BindError::HostKeyTooLong)
    );
}

#[test]
fn a_connection_has_at_most_sixteen_binds() {
    let mut session = Session::default();
    for index in 0..MAXIMUM_SESSION_BINDS {
        let id = [u8::try_from(index).unwrap(); 8];
        assert!(session.bind(&bind_contents(&HOST_SEED, &id, true)).is_ok());
    }
    assert_eq!(
        session
            .bind(&bind_contents(&HOST_SEED, b"one more", true))
            .err(),
        Some(BindError::TooMany)
    );
}

#[test]
fn extensions_are_answered_like_openssh() {
    let (daemon, _) = managed_daemon();
    let peer = peer();
    let mut session = Session::default();
    let query = daemon.dispatch_on(&extension_message("query", &[]), peer, None, &mut session);
    let mut reader = Reader::new(&query[4..]);
    assert_eq!(reader.u8(), Ok(EXTENSION_RESPONSE));
    assert_eq!(reader.str(), Ok("query"));
    assert_eq!(reader.str(), Ok("session-bind@openssh.com"));
    assert_eq!(reader.finish(), Ok(()));
    assert_eq!(
        u32::from_be_bytes(query[..4].try_into().unwrap()) as usize,
        query.len() - 4
    );

    let unknown = extension_message("unknown@example.org", &[]);
    assert_eq!(
        &daemon.dispatch_on(&unknown, peer, None, &mut session)[..],
        FAILURE_REPLY
    );
    let forged = extension_message("session-bind@openssh.com", &[0, 0, 0, 1]);
    assert_eq!(
        &daemon.dispatch_on(&forged, peer, None, &mut session)[..],
        EXTENSION_FAILURE_REPLY
    );

    let lock = passphrase_message(LOCK, LOCK_PASSPHRASE);
    assert_eq!(&daemon.dispatch(&lock, peer, None)[..], SUCCESS_REPLY);
    let mut bound = Session::default();
    let bind = extension_message(
        "session-bind@openssh.com",
        &bind_contents(&HOST_SEED, b"locked", false),
    );
    assert_eq!(
        &daemon.dispatch_on(&bind, peer, None, &mut bound)[..],
        SUCCESS_REPLY
    );
    assert_eq!(bound.binds().len(), 1);
    assert_eq!(
        &daemon.dispatch_on(&extension_message("query", &[]), peer, None, &mut bound)[..],
        FAILURE_REPLY
    );
}

#[test]
fn sign_requests_carry_the_forwarding_chain() {
    let (daemon, signer) = managed_daemon();
    let peer = peer();
    let key = sk_key(TEST_APPLICATION).public_key;
    let data = sshsig::signed_data_for_message("git", HashAlgorithm::Sha512, b"commit");
    let request = sign_message(&key, &data);
    let mut session = Session::default();
    let first = bind_contents(&HOST_SEED, b"first hop", true);
    let second = bind_contents(&OTHER_HOST_SEED, b"second hop", true);
    let target = bind_contents(&HOST_SEED, b"target", false);
    for bind in [&first, &second, &target] {
        let message = extension_message("session-bind@openssh.com", bind);
        assert_eq!(
            &daemon.dispatch_on(&message, peer, None, &mut session)[..],
            SUCCESS_REPLY
        );
    }
    let reply = daemon.dispatch_on(&request, peer, None, &mut session);
    assert_eq!(reply[4], SIGN_RESPONSE);
    let fingerprint = |seed: &[u8; 32]| {
        PublicKey::Ed25519(host_key(seed).verifying_key().to_bytes())
            .fingerprint()
            .to_string()
    };
    let mut failed = Session::default();
    assert!(failed.bind(&[0]).is_err());
    daemon.dispatch_on(&request, peer, None, &mut failed);
    daemon.dispatch(&request, peer, None);
    assert_eq!(
        *signer.chains.lock().unwrap(),
        [
            vec![fingerprint(&HOST_SEED), fingerprint(&OTHER_HOST_SEED)],
            vec![UNVERIFIED_HOST.to_owned()],
            Vec::new(),
        ]
    );
}

#[test]
fn vendor_extensions_are_refused_on_bound_connections() {
    let (daemon, _) = managed_daemon();
    let owner = peer();
    let other = Peer {
        uid: owner.uid + 1,
        ..owner
    };
    let mut session = Session::default();
    assert!(daemon.vendor_extension_permitted(owner, &session));
    assert!(!daemon.vendor_extension_permitted(other, &session));
    let root = Peer { uid: 0, ..owner };
    assert!(daemon.vendor_extension_permitted(root, &session));
    let bind = bind_contents(&HOST_SEED, b"bound", true);
    session.bind(&bind).unwrap();
    assert!(!daemon.vendor_extension_permitted(owner, &session));
    let mut failed = Session::default();
    assert!(failed.bind(&[1]).is_err());
    assert!(!daemon.vendor_extension_permitted(root, &failed));
}

#[test]
fn failed_binds_keep_their_place_in_the_forwarding_chain() {
    let fingerprint = |seed: &[u8; 32]| {
        PublicKey::Ed25519(host_key(seed).verifying_key().to_bytes())
            .fingerprint()
            .to_string()
    };
    let forge = |mut contents: Vec<u8>| {
        let signature_byte = contents.len() - 2;
        contents[signature_byte] ^= 1;
        contents
    };

    let mut local = Session::default();
    let unverified_destination = forge(bind_contents(&HOST_SEED, b"local", false));
    assert_eq!(
        local.bind(&unverified_destination).err(),
        Some(BindError::Signature)
    );
    assert!(local.bind_failed());
    assert_eq!(local.forwarding_chain(), Vec::<String>::new());

    let mut middle = Session::default();
    middle
        .bind(&bind_contents(&HOST_SEED, b"first", true))
        .unwrap();
    assert!(
        middle
            .bind(&forge(bind_contents(&OTHER_HOST_SEED, b"bad", true)))
            .is_err()
    );
    assert!(middle.bind(&[0]).is_err());
    middle
        .bind(&bind_contents(&OTHER_HOST_SEED, b"second", true))
        .unwrap();
    assert!(
        middle
            .bind(&forge(bind_contents(&HOST_SEED, b"target", false)))
            .is_err()
    );
    assert_eq!(
        middle.forwarding_chain(),
        [
            fingerprint(&HOST_SEED),
            UNVERIFIED_HOST.to_owned(),
            fingerprint(&OTHER_HOST_SEED),
        ]
    );

    let mut first = Session::default();
    assert!(first.bind(&[1, 2, 3]).is_err());
    first
        .bind(&bind_contents(&HOST_SEED, b"after", true))
        .unwrap();
    assert_eq!(
        first.forwarding_chain(),
        [UNVERIFIED_HOST.to_owned(), fingerprint(&HOST_SEED)]
    );
}

#[derive(Default)]
struct ForgettingSigner {
    scopes: Mutex<Vec<Forget>>,
}

impl Signer for Arc<ForgettingSigner> {
    fn sign(&self, _request: &SignRequest<'_>) -> Option<Vec<u8>> {
        None
    }

    fn forget(&self, scope: Forget) -> usize {
        self.scopes.lock().unwrap().push(scope);
        1
    }
}

fn forgetting_daemon() -> (Arc<Daemon>, Arc<ForgettingSigner>, PublicKey) {
    let mut store = KeyStore::default();
    let key = sk_key(TEST_APPLICATION);
    let public_key = key.public_key.clone();
    store.push(key).unwrap();
    let signer = Arc::new(ForgettingSigner::default());
    let daemon = Daemon::new(
        current_uid(),
        store,
        BrokerRegistry::new(),
        Box::new(Arc::clone(&signer)),
    );
    (daemon, signer, public_key)
}

fn own_peer() -> Peer {
    Peer {
        pid: std::process::id(),
        uid: current_uid(),
        gid: 0,
    }
}

#[test]
fn forget_removes_tickets_only_for_permitted_callers() {
    let (daemon, signer, _) = forgetting_daemon();
    let own = own_peer();
    assert_eq!(
        &daemon.dispatch(&forget_message(true), own, None)[..],
        SUCCESS_REPLY
    );
    let terminal = ProcessStat::read(std::process::id()).unwrap();
    let reply = daemon.dispatch(&forget_message(false), own, None);
    let mut expected = vec![Forget::All];
    if terminal.tty == 0 {
        assert_eq!(&reply[..], FAILURE_REPLY);
    } else {
        assert_eq!(&reply[..], SUCCESS_REPLY);
        expected.push(Forget::Terminal {
            tty: terminal.tty,
            session: terminal.session,
        });
    }
    let stranger = Peer {
        uid: current_uid() + 1,
        ..own
    };
    assert_eq!(
        &daemon.dispatch(&forget_message(true), stranger, None)[..],
        FAILURE_REPLY
    );
    let mut bound = Session::default();
    assert!(bound.bind(b"not a bind").is_err());
    assert_eq!(
        &daemon.dispatch_on(&forget_message(true), own, None, &mut bound)[..],
        FAILURE_REPLY
    );
    let mut long = forget_message(true);
    long.push(0);
    assert_eq!(&daemon.dispatch(&long, own, None)[..], FAILURE_REPLY);
    let mut unknown = forget_message(true);
    let last = unknown.len() - 1;
    unknown[last] = 7;
    assert_eq!(&daemon.dispatch(&unknown, own, None)[..], FAILURE_REPLY);
    assert_eq!(*signer.scopes.lock().unwrap(), expected);
}

#[test]
fn lock_and_remove_forget_tickets() {
    let (daemon, signer, public_key) = forgetting_daemon();
    let own = own_peer();
    let mut remove = vec![REMOVE_IDENTITY];
    remove.put_string(&public_key.to_blob());
    assert_eq!(&daemon.dispatch(&remove, own, None)[..], SUCCESS_REPLY);
    assert_eq!(
        &daemon.dispatch(&[REMOVE_ALL_IDENTITIES], own, None)[..],
        SUCCESS_REPLY
    );
    assert_eq!(
        &daemon.dispatch(&passphrase_message(LOCK, b"secret"), own, None)[..],
        SUCCESS_REPLY
    );
    assert_eq!(
        &daemon.dispatch(&passphrase_message(UNLOCK, b"secret"), own, None)[..],
        SUCCESS_REPLY
    );
    assert_eq!(
        *signer.scopes.lock().unwrap(),
        [
            Forget::Key(public_key.fingerprint()),
            Forget::All,
            Forget::All
        ]
    );
}

const STATE_KEY: &str = "state.key";
const EXPORTED_KEY: &str = "exported.key";
const READ_ONLY_MODE: u32 = 0o400;
const MODE_BITS: u32 = 0o777;
const READ_ONLY_DIRECTORY_MODE: u32 = 0o500;
const PRIVATE_DIRECTORY_MODE: u32 = 0o700;

fn root_peer() -> Peer {
    Peer {
        uid: ROOT_UID,
        ..own_peer()
    }
}

fn management_daemon(
    directory: &Directory,
    salt_secret: Option<SaltSecret>,
    origin: SaltOrigin,
) -> (Arc<Daemon>, Arc<SaltCell>) {
    management_daemon_with(
        directory,
        salt_secret,
        origin,
        Box::new(Arc::new(RecordingSigner::default())),
    )
}

fn management_daemon_with(
    directory: &Directory,
    salt_secret: Option<SaltSecret>,
    origin: SaltOrigin,
    signer: Box<dyn Signer>,
) -> (Arc<Daemon>, Arc<SaltCell>) {
    let state = directory.subdirectory("state");
    let salt_id = salt_secret.as_ref().map(SaltSecret::id);
    let (store, problems) = keys::load_with(None, &state, salt_id.as_ref());
    let salt = Arc::new(SaltCell::new(salt_secret));
    let daemon = Daemon::managed(
        current_uid(),
        BrokerRegistry::new(),
        signer,
        Management::new(state, None, Arc::clone(&salt), origin, store, problems),
    );
    (daemon, salt)
}

fn management_call(
    daemon: &Daemon,
    peer: Peer,
    name: &str,
    contents: &[u8],
) -> Result<Vec<u8>, String> {
    let mut message = vec![EXTENSION];
    message.put_str(name);
    message.extend_from_slice(contents);
    let reply = daemon.dispatch(&message, peer, None);
    let body = &reply[LENGTH_PREFIX_LENGTH..];
    if body == &FAILURE_REPLY[LENGTH_PREFIX_LENGTH..] {
        return Err("failure".into());
    }
    assert_eq!(body[0], SUCCESS);
    match manage::parse_reply(&body[1..]).unwrap() {
        Outcome::Done(payload) => Ok(payload.to_vec()),
        Outcome::Refused(reason) => Err(reason.to_owned()),
    }
}

fn text_payload(payload: &[u8]) -> String {
    let mut reader = Reader::new(payload);
    let text = reader.str().unwrap().to_owned();
    reader.finish().unwrap();
    text
}

fn salt_request(text: &str) -> Vec<u8> {
    let mut contents = Vec::new();
    contents.put_str(text);
    contents
}

fn status_of(daemon: &Daemon) -> manage::Status {
    manage::decode_status(&management_call(daemon, own_peer(), STATUS_EXTENSION, &[]).unwrap())
        .unwrap()
}

#[test]
fn list_and_status_show_the_keys_and_the_salt_secret() {
    let directory = Directory::new();
    let salt_secret = SaltSecret::from_bytes(&SALT);
    let keys = directory.subdirectory("state/keys");
    write_key(&keys, STATE_KEY, &key_file(&salt_secret, 1, "work"));
    let other = SaltSecret::from_bytes(&OTHER_SALT);
    write_key(&keys, "other.key", &key_file(&other, 2, "old"));
    let (daemon, _) = management_daemon(&directory, Some(salt_secret), SaltOrigin::Stored);
    let list =
        manage::decode_list(&management_call(&daemon, own_peer(), LIST_EXTENSION, &[]).unwrap())
            .unwrap();
    assert_eq!(list.keys.len(), 1);
    assert!(list.keys[0].line.starts_with("ssh-mldsa44-ed25519 "));
    assert!(list.keys[0].line.ends_with(" work"));
    assert_eq!(list.keys[0].source, manage::Source::State);
    assert_eq!(list.keys[0].labels, vec!["Test Key".to_owned()]);
    assert!(!list.keys[0].hidden);
    assert_eq!(list.problems.len(), 1, "{:?}", list.problems);
    let status = status_of(&daemon);
    assert!(!status.locked);
    assert_eq!(status.keys, 1);
    assert_eq!(status.salt, SaltOrigin::Stored);
    assert_eq!(status.salt_id, Some(SaltSecret::from_bytes(&SALT).id()));
    assert!(!status.salt_exported);
    assert_eq!(
        &daemon.dispatch(&passphrase_message(LOCK, b"secret"), own_peer(), None)[..],
        SUCCESS_REPLY
    );
    assert!(status_of(&daemon).locked);
    assert_eq!(
        management_call(&daemon, own_peer(), LIST_EXTENSION, &[]),
        Err("failure".into())
    );
    assert_eq!(
        management_call(&daemon, own_peer(), LIST_EXTENSION, &[0]),
        Err("failure".into())
    );
}

#[test]
fn salt_secret_commands_are_only_for_root() {
    let directory = Directory::new();
    let (daemon, _) = management_daemon(
        &directory,
        Some(SaltSecret::from_bytes(&SALT)),
        SaltOrigin::Stored,
    );
    let refused = management_call(&daemon, own_peer(), SALT_EXPORT_EXTENSION, &[]).unwrap_err();
    assert!(refused.contains("Only root"), "{refused}");
    assert!(management_call(&daemon, own_peer(), SALT_GENERATE_EXTENSION, &[]).is_err());
    let stranger = Peer {
        uid: current_uid() + 1,
        ..own_peer()
    };
    assert_eq!(
        management_call(&daemon, stranger, STATUS_EXTENSION, &[]),
        Err("failure".into())
    );
    let text =
        text_payload(&management_call(&daemon, root_peer(), SALT_EXPORT_EXTENSION, &[]).unwrap());
    assert_eq!(
        salt::from_text(&text).unwrap().id(),
        SaltSecret::from_bytes(&SALT).id()
    );
    assert!(status_of(&daemon).salt_exported);
    let mut bound = Session::default();
    assert!(bound.bind(b"not a bind").is_err());
    let mut message = vec![EXTENSION];
    message.put_str(SALT_EXPORT_EXTENSION);
    assert_eq!(
        &daemon.dispatch_on(&message, root_peer(), None, &mut bound)[..],
        FAILURE_REPLY
    );
}

#[test]
fn the_salt_secret_is_kept_while_keys_use_it() {
    let directory = Directory::new();
    let salt_secret = SaltSecret::from_bytes(&SALT);
    let keys = directory.subdirectory("state/keys");
    let exports = directory.subdirectory("state/exports");
    write_key(&keys, STATE_KEY, &key_file(&salt_secret, 1, "work"));
    write_key(
        &exports,
        EXPORTED_KEY,
        &key_file(&salt_secret, 2, "exported"),
    );
    fs::write(exports.join("broken.key"), "not a key").unwrap();
    let (daemon, salt) = management_daemon(&directory, Some(salt_secret), SaltOrigin::Stored);
    let other = salt::to_text(&SaltSecret::from_bytes(&OTHER_SALT));
    let refused = management_call(
        &daemon,
        root_peer(),
        SALT_IMPORT_EXTENSION,
        &salt_request(&other),
    )
    .unwrap_err();
    for name in [STATE_KEY, EXPORTED_KEY, "broken.key"] {
        assert!(refused.contains(name), "{refused}");
    }
    assert!(management_call(&daemon, root_peer(), SALT_GENERATE_EXTENSION, &[]).is_err());
    assert_eq!(
        salt.current().unwrap().id(),
        SaltSecret::from_bytes(&SALT).id()
    );
    let same = salt::to_text(&SaltSecret::from_bytes(&SALT));
    let message = text_payload(
        &management_call(
            &daemon,
            root_peer(),
            SALT_IMPORT_EXTENSION,
            &salt_request(&same),
        )
        .unwrap(),
    );
    assert!(message.contains("already"), "{message}");
    assert!(status_of(&daemon).salt_exported);
    let bad = management_call(
        &daemon,
        root_peer(),
        SALT_IMPORT_EXTENSION,
        &salt_request("short"),
    )
    .unwrap_err();
    assert!(bad.contains("isn't a backup"), "{bad}");
    let mut long = salt_request(&same);
    long.push(0);
    assert_eq!(
        management_call(&daemon, root_peer(), SALT_IMPORT_EXTENSION, &long),
        Err("failure".into())
    );
}

#[test]
fn an_imported_salt_secret_makes_the_waiting_keys_usable() {
    let directory = Directory::new();
    let imported = SaltSecret::from_bytes(&OTHER_SALT);
    let keys = directory.subdirectory("state/keys");
    write_key(&keys, STATE_KEY, &key_file(&imported, 1, "restored"));
    let state = directory.path("state");
    assert!(salt::open(None, &state, false).unwrap().is_none());
    let (daemon, salt) = management_daemon(&directory, None, SaltOrigin::Missing);
    let before =
        manage::decode_list(&management_call(&daemon, own_peer(), LIST_EXTENSION, &[]).unwrap())
            .unwrap();
    assert_eq!(before.keys, Vec::new());
    assert!(before.problems[0].contains("the salt secret is missing"));
    let status = status_of(&daemon);
    assert_eq!(status.salt, SaltOrigin::Missing);
    assert_eq!(status.salt_id, None);
    assert!(management_call(&daemon, root_peer(), SALT_EXPORT_EXTENSION, &[]).is_err());
    let text = salt::to_text(&imported);
    management_call(
        &daemon,
        root_peer(),
        SALT_IMPORT_EXTENSION,
        &salt_request(&text),
    )
    .unwrap();
    assert_eq!(salt.current().unwrap().id(), imported.id());
    let after =
        manage::decode_list(&management_call(&daemon, own_peer(), LIST_EXTENSION, &[]).unwrap())
            .unwrap();
    assert_eq!(after.keys.len(), 1);
    assert!(after.problems.is_empty(), "{:?}", after.problems);
    let status = status_of(&daemon);
    assert_eq!(status.salt, SaltOrigin::Stored);
    assert_eq!(status.salt_id, Some(imported.id()));
    assert!(status.salt_exported);
    let path = state.join(SALT_SECRET_NAME);
    assert_eq!(fs::read(&path).unwrap(), OTHER_SALT);
    assert_eq!(
        fs::metadata(&path).unwrap().mode() & MODE_BITS,
        READ_ONLY_MODE
    );
    let (reopened, _) = salt::open(None, &state, false).unwrap().unwrap();
    assert_eq!(reopened.id(), imported.id());
}

#[test]
fn a_declared_salt_secret_is_never_replaced() {
    let directory = Directory::new();
    let (daemon, salt) = management_daemon(
        &directory,
        Some(SaltSecret::from_bytes(&SALT)),
        SaltOrigin::Declared,
    );
    let text = salt::to_text(&SaltSecret::from_bytes(&OTHER_SALT));
    for (name, contents) in [
        (SALT_IMPORT_EXTENSION, salt_request(&text)),
        (SALT_GENERATE_EXTENSION, Vec::new()),
    ] {
        let refused = management_call(&daemon, root_peer(), name, &contents).unwrap_err();
        assert!(refused.contains("declared"), "{refused}");
    }
    assert_eq!(
        salt.current().unwrap().id(),
        SaltSecret::from_bytes(&SALT).id()
    );
    assert!(!directory.path("state").join(SALT_SECRET_NAME).exists());
}

#[test]
fn a_new_salt_secret_is_made_only_without_dependent_keys() {
    let directory = Directory::new();
    let old = SaltSecret::from_bytes(&SALT);
    let state = directory.subdirectory("state");
    salt::store(&state, &old).unwrap();
    salt::write_marker(&state, &old.id()).unwrap();
    let (daemon, salt) = management_daemon(&directory, Some(old), SaltOrigin::Stored);
    management_call(&daemon, root_peer(), SALT_GENERATE_EXTENSION, &[]).unwrap();
    let new = salt.current().unwrap();
    assert_ne!(new.id(), SaltSecret::from_bytes(&SALT).id());
    assert_eq!(
        fs::read(state.join(SALT_SECRET_NAME)).unwrap(),
        new.as_bytes()
    );
    assert_eq!(salt::read_marker(&state), None);
    let status = status_of(&daemon);
    assert_eq!(status.salt, SaltOrigin::Generated);
    assert!(!status.salt_exported);
}

#[test]
fn reloaded_keys_keep_added_keys_and_removals() {
    let directory = Directory::new();
    let salt_secret = SaltSecret::from_bytes(&SALT);
    let keys = directory.subdirectory("state/keys");
    write_key(&keys, STATE_KEY, &key_file(&salt_secret, 1, "work"));
    write_key(&keys, "second.key", &key_file(&salt_secret, 2, "second"));
    let state = directory.path("state");
    let (mut store, _) = keys::load(None, &state, &salt_secret.id());
    store
        .add(LoadedKey {
            source: KeySource::Runtime,
            ..sk_key(TEST_APPLICATION)
        })
        .unwrap();
    let removed = store.keys()[0].public_key.to_blob();
    assert!(store.remove(&removed));
    assert_eq!(store.keys().len(), 2);
    let (loaded, _) = keys::load(None, &state, &salt_secret.id());
    store.reload(loaded).unwrap();
    assert_eq!(store.keys().len(), 2);
    assert!(store.find(&removed).is_none());
    assert_eq!(store.entries().count(), 3);
    assert!(
        store
            .keys()
            .iter()
            .any(|key| key.source == KeySource::Runtime)
    );
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RaceAction {
    Lock,
    LockAndUnlock,
    Remove,
    RemoveAll,
    Nothing,
}

struct RacingSigner {
    daemon: std::sync::OnceLock<std::sync::Weak<Daemon>>,
    action: RaceAction,
    scopes: Mutex<Vec<Forget>>,
}

impl Signer for Arc<RacingSigner> {
    fn sign(&self, request: &SignRequest<'_>) -> Option<Vec<u8>> {
        let daemon = self.daemon.get()?.upgrade()?;
        let messages = match self.action {
            RaceAction::Lock => vec![passphrase_message(LOCK, b"secret")],
            RaceAction::LockAndUnlock => vec![
                passphrase_message(LOCK, b"secret"),
                passphrase_message(UNLOCK, b"secret"),
            ],
            RaceAction::Remove => {
                let mut remove = vec![REMOVE_IDENTITY];
                remove.put_string(&request.key.public_key.to_blob());
                vec![remove]
            }
            RaceAction::RemoveAll => vec![vec![REMOVE_ALL_IDENTITIES]],
            RaceAction::Nothing => return Some(FAKE_SIGNATURE.to_vec()),
        };
        for message in messages {
            assert_eq!(
                &daemon.dispatch(&message, own_peer(), None)[..],
                SUCCESS_REPLY
            );
        }
        self.scopes.lock().unwrap().clear();
        Some(FAKE_SIGNATURE.to_vec())
    }

    fn forget(&self, scope: Forget) -> usize {
        self.scopes.lock().unwrap().push(scope);
        1
    }
}

fn racing_scopes(action: RaceAction) -> Vec<Forget> {
    let mut store = KeyStore::default();
    let key = sk_key(TEST_APPLICATION);
    let public_key = key.public_key.clone();
    store.push(key).unwrap();
    let signer = Arc::new(RacingSigner {
        daemon: std::sync::OnceLock::new(),
        action,
        scopes: Mutex::new(Vec::new()),
    });
    let daemon = Daemon::new(
        current_uid(),
        store,
        BrokerRegistry::new(),
        Box::new(Arc::clone(&signer)),
    );
    signer.daemon.set(Arc::downgrade(&daemon)).unwrap();
    let reply = daemon.dispatch(&sign_message(&public_key, b"data"), own_peer(), None);
    assert_eq!(reply[LENGTH_PREFIX_LENGTH], SIGN_RESPONSE);
    signer.scopes.lock().unwrap().clone()
}

#[test]
fn tickets_made_while_the_agent_locks_or_removes_the_key_are_forgotten() {
    assert_eq!(racing_scopes(RaceAction::Lock), [Forget::All]);
    assert_eq!(racing_scopes(RaceAction::LockAndUnlock), [Forget::All]);
    let key = sk_key(TEST_APPLICATION).public_key.fingerprint();
    assert_eq!(racing_scopes(RaceAction::Remove), [Forget::Key(key)]);
    assert_eq!(racing_scopes(RaceAction::RemoveAll), [Forget::Key(key)]);
    assert_eq!(racing_scopes(RaceAction::Nothing), []);
}

const CONCURRENT_ROUNDS: usize = 50;
const DEADLOCK_TIMEOUT: Duration = Duration::from_secs(30);
const NO_ACCESS_MODE: u32 = 0;
const DIRECTORY_MODE: u32 = 0o700;

#[test]
fn list_and_status_do_not_block_salt_secret_changes() {
    let directory = Directory::new();
    let (daemon, _) = management_daemon(
        &directory,
        Some(SaltSecret::from_bytes(&SALT)),
        SaltOrigin::Stored,
    );
    let (done, finished) = std::sync::mpsc::channel();
    let reader = Arc::clone(&daemon);
    let listed = done.clone();
    let listing = std::thread::spawn(move || {
        for _ in 0..CONCURRENT_ROUNDS {
            management_call(&reader, own_peer(), LIST_EXTENSION, &[]).unwrap();
            status_of(&reader);
        }
        listed.send(()).unwrap();
    });
    let importing = std::thread::spawn(move || {
        let secrets = [
            SaltSecret::from_bytes(&OTHER_SALT),
            SaltSecret::from_bytes(&SALT),
        ];
        for round in 0..CONCURRENT_ROUNDS {
            let text = salt::to_text(&secrets[round % secrets.len()]);
            management_call(
                &daemon,
                root_peer(),
                SALT_IMPORT_EXTENSION,
                &salt_request(&text),
            )
            .unwrap();
        }
        done.send(()).unwrap();
    });
    finished.recv_timeout(DEADLOCK_TIMEOUT).unwrap();
    finished.recv_timeout(DEADLOCK_TIMEOUT).unwrap();
    listing.join().unwrap();
    importing.join().unwrap();
}

#[test]
fn an_import_uses_the_new_salt_secret_when_the_marker_cannot_be_written() {
    let directory = Directory::new();
    let (daemon, salt) = management_daemon(
        &directory,
        Some(SaltSecret::from_bytes(&SALT)),
        SaltOrigin::Stored,
    );
    let state = directory.path("state");
    fs::create_dir(state.join(salt::SALT_MARKER_NAME)).unwrap();
    let imported = SaltSecret::from_bytes(&OTHER_SALT);
    let message = text_payload(
        &management_call(
            &daemon,
            root_peer(),
            SALT_IMPORT_EXTENSION,
            &salt_request(&salt::to_text(&imported)),
        )
        .unwrap(),
    );
    assert!(message.contains("backup marker"), "{message}");
    assert_eq!(salt.current().unwrap().id(), imported.id());
    assert_eq!(salt::stored_id(&state), Some(imported.id()));
    assert!(!status_of(&daemon).salt_exported);
}

#[test]
fn a_new_salt_secret_is_refused_while_keys_wait_for_a_missing_one() {
    let directory = Directory::new();
    let keys = directory.subdirectory("state/keys");
    let lost = SaltSecret::from_bytes(&OTHER_SALT);
    write_key(&keys, STATE_KEY, &key_file(&lost, 1, "waiting"));
    let (daemon, salt) = management_daemon(&directory, None, SaltOrigin::Missing);
    let refusal = management_call(&daemon, root_peer(), SALT_GENERATE_EXTENSION, &[]).unwrap_err();
    assert!(refusal.contains("missing"), "{refusal}");
    assert!(refusal.contains(STATE_KEY), "{refusal}");
    assert!(salt.current().is_none());
    assert_eq!(salt::stored_id(&directory.path("state")), None);
}

#[test]
fn a_key_directory_that_cannot_be_read_keeps_the_salt_secret() {
    let directory = Directory::new();
    let keys = directory.subdirectory("state/keys");
    let salt_secret = SaltSecret::from_bytes(&SALT);
    let id = salt_secret.id();
    let (daemon, salt) = management_daemon(&directory, Some(salt_secret), SaltOrigin::Stored);
    fs::set_permissions(&keys, fs::Permissions::from_mode(NO_ACCESS_MODE)).unwrap();
    let readable = fs::read_dir(&keys).is_ok();
    let refusal = management_call(&daemon, root_peer(), SALT_GENERATE_EXTENSION, &[]);
    fs::set_permissions(&keys, fs::Permissions::from_mode(DIRECTORY_MODE)).unwrap();
    if readable {
        return;
    }
    let refusal = refusal.unwrap_err();
    assert!(refusal.contains("keys"), "{refusal}");
    assert_eq!(salt.current().unwrap().id(), id);
}

#[test]
fn reloaded_stored_sk_keys_keep_their_constraints() {
    let stored = || LoadedKey {
        source: KeySource::State,
        ..sk_key(TEST_APPLICATION)
    };
    let constraints = KeyConstraints {
        confirm: true,
        expires: None,
        ..KeyConstraints::default()
    };
    let mut store = KeyStore::default();
    store.push(stored()).unwrap();
    store
        .add(LoadedKey {
            source: KeySource::Runtime,
            constraints: constraints.clone(),
            ..sk_key(TEST_APPLICATION)
        })
        .unwrap();
    assert_eq!(store.keys()[0].constraints, constraints);
    let mut loaded = KeyStore::default();
    loaded.push(stored()).unwrap();
    store.reload(loaded).unwrap();
    assert_eq!(store.keys().len(), 1);
    assert_eq!(store.keys()[0].constraints, constraints);
    assert_eq!(store.keys()[0].source, KeySource::State);
}

const NEW_KEY_COMMENT: &str = "new@test";
const SKIPPED_DEVICE: &str = "U2F only";
const PRIVATE_FILE_MODE: u32 = 0o600;

#[derive(Default)]
struct CreatingSigner {
    daemon: std::sync::OnceLock<std::sync::Weak<Daemon>>,
    change_salt: bool,
    lock_agent: std::sync::atomic::AtomicBool,
    change_file: std::sync::atomic::AtomicBool,
    added: AtomicUsize,
    proved: Mutex<Vec<usize>>,
    refuse_proof: std::sync::atomic::AtomicBool,
    created: AtomicUsize,
    forgotten: Mutex<Vec<Forget>>,
    change_salt_in_proof: std::sync::atomic::AtomicBool,
    probe_in_forget: Mutex<Option<PublicKey>>,
    signed_wraps: Mutex<Vec<usize>>,
}

impl Signer for Arc<CreatingSigner> {
    fn sign(&self, request: &SignRequest<'_>) -> Option<Vec<u8>> {
        if let StoredKey::MlDsa44Ed25519(file) = &request.key.stored {
            self.signed_wraps.lock().unwrap().push(file.wraps().len());
        }
        None
    }

    fn create(
        &self,
        request: &CreateRequest<'_>,
        secret: NewSecret,
    ) -> Result<Created, ManageError> {
        match secret {
            NewSecret::MlDsa44Ed25519(seed) => {
                Ok(self.create_mldsa44_ed25519(request, &seed).any())
            }
            NewSecret::MlDsa87P384(secret) => Ok(self.create_mldsa87_p384(request, &secret).any()),
        }
    }

    fn add(&self, request: &AddRequest<'_>) -> Result<Added, ManageError> {
        match &request.key.stored {
            StoredKey::MlDsa87P384(_) => self
                .add_wrap_of::<Mldsa87P384Algorithm>(request)
                .map(Added::any),
            StoredKey::MlDsa44Ed25519(_) | StoredKey::Sk(_) => {
                self.add_wrap(request).map(Added::any)
            }
        }
    }

    fn prove(&self, request: ProveRequest<'_>) -> Result<(), ManageError> {
        self.proved.lock().unwrap().push(request.file.wraps().len());
        if matches!(request.file, AnyKeyFile::MlDsa87P384(_)) {
            return Ok(());
        }
        if self.refuse_proof.load(Ordering::SeqCst) {
            return Err(REFUSED_PROOF.into());
        }
        if self.change_file.load(Ordering::SeqCst) {
            fs::write(&request.key.path, CHANGED_KEY_TEXT).unwrap();
        }
        if self.change_salt_in_proof.load(Ordering::SeqCst) {
            fs::remove_file(&request.key.path).unwrap();
            let daemon = self
                .daemon
                .get()
                .and_then(std::sync::Weak::upgrade)
                .unwrap();
            management_call(&daemon, root_peer(), SALT_GENERATE_EXTENSION, &[]).unwrap();
        }
        self.lock_if_asked();
        Ok(())
    }

    fn forget(&self, scope: Forget) -> usize {
        self.forgotten.lock().unwrap().push(scope);
        let probe = self.probe_in_forget.lock().unwrap().take();
        if let Some(key) = probe {
            let daemon = self
                .daemon
                .get()
                .and_then(std::sync::Weak::upgrade)
                .unwrap();
            daemon.dispatch(&sign_message(&key, b"probe"), own_peer(), None);
        }
        0
    }
}

impl CreatingSigner {
    fn create_mldsa44_ed25519(
        &self,
        request: &CreateRequest<'_>,
        seed: &Mldsa44Ed25519Seed,
    ) -> Created<KeyFile> {
        self.created.fetch_add(1, Ordering::SeqCst);
        if self.change_salt {
            let daemon = self
                .daemon
                .get()
                .and_then(std::sync::Weak::upgrade)
                .unwrap();
            management_call(&daemon, root_peer(), SALT_GENERATE_EXTENSION, &[]).unwrap();
        }
        self.lock_if_asked();
        let new = NewKeyFile::new(&request.salt_secret).unwrap();
        let pending = new.prepare_wrap(&request.salt_secret).unwrap();
        let credential = Credential {
            rp_id: RP_ID.into(),
            credential_id: vec![3; 64].into(),
            flags: WrapFlags::new(false, false),
            aaguid: [1; 16],
            label: "Test Key".into(),
        };
        let file = new
            .finish(
                seed,
                request.comment,
                vec![(
                    credential,
                    pending,
                    HmacSecretOutput::from_bytes(&DEVICE_OUTPUT),
                )],
            )
            .unwrap();
        Created {
            file,
            skipped: vec![SKIPPED_DEVICE.into()],
        }
    }

    fn create_mldsa87_p384(
        &self,
        request: &CreateRequest<'_>,
        secret: &Mldsa87P384Secret,
    ) -> Created<Mldsa87P384KeyFile> {
        self.created.fetch_add(1, Ordering::SeqCst);
        let new = NewKeyFile::new(&request.salt_secret).unwrap();
        let pending = new.prepare_wrap(&request.salt_secret).unwrap();
        let credential = Credential {
            rp_id: RP_ID.into(),
            credential_id: vec![3; 64].into(),
            flags: WrapFlags::new(false, false),
            aaguid: [1; 16],
            label: "Test Key".into(),
        };
        let file = new
            .finish(
                secret,
                request.comment,
                vec![(
                    credential,
                    pending,
                    HmacSecretOutput::from_bytes(&DEVICE_OUTPUT),
                )],
            )
            .unwrap();
        Created {
            file,
            skipped: vec![SKIPPED_DEVICE.into()],
        }
    }

    fn add_wrap_of<K: StoredAlgorithm>(
        &self,
        request: &AddRequest<'_>,
    ) -> Result<Added<KeyFileOf<K>>, ManageError> {
        let round = self.added.fetch_add(1, Ordering::SeqCst);
        let Some(stored) = K::stored_file(&request.key.stored) else {
            return Err("the key is not encrypted".into());
        };
        let mut file = stored.clone();
        let dek = file
            .unwrap_dek(0, &HmacSecretOutput::from_bytes(&DEVICE_OUTPUT))
            .unwrap();
        let pending = file.prepare_wrap(&request.salt_secret).unwrap();
        let credential = Credential {
            rp_id: RP_ID.into(),
            credential_id: vec![u8::try_from(round + FIRST_ADDED_CREDENTIAL).unwrap(); 64].into(),
            flags: WrapFlags::new(false, false),
            aaguid: [2; 16],
            label: SECOND_DEVICE.into(),
        };
        file.add_wrap(
            &dek,
            credential,
            pending,
            &HmacSecretOutput::from_bytes(&SECOND_DEVICE_OUTPUT),
        )
        .unwrap();
        Ok(Added {
            file,
            label: SECOND_DEVICE.into(),
        })
    }

    fn lock_if_asked(&self) {
        if self.lock_agent.load(Ordering::SeqCst) {
            let daemon = self
                .daemon
                .get()
                .and_then(std::sync::Weak::upgrade)
                .unwrap();
            assert_eq!(
                &daemon.dispatch(&passphrase_message(LOCK, LOCK_PASSPHRASE), own_peer(), None)[..],
                &SUCCESS_REPLY[..]
            );
        }
    }

    fn add_wrap(&self, request: &AddRequest<'_>) -> Result<Added<KeyFile>, ManageError> {
        let round = self.added.fetch_add(1, Ordering::SeqCst);
        let StoredKey::MlDsa44Ed25519(stored) = &request.key.stored else {
            return Err("the key is not encrypted".into());
        };
        let mut file = (**stored).clone();
        if self.change_file.load(Ordering::SeqCst) {
            fs::write(&request.key.path, CHANGED_KEY_TEXT).unwrap();
        }
        self.lock_if_asked();
        let dek = file
            .unwrap_dek(0, &HmacSecretOutput::from_bytes(&DEVICE_OUTPUT))
            .unwrap();
        let pending = file.prepare_wrap(&request.salt_secret).unwrap();
        let credential = Credential {
            rp_id: RP_ID.into(),
            credential_id: vec![u8::try_from(round + FIRST_ADDED_CREDENTIAL).unwrap(); 64].into(),
            flags: WrapFlags::new(false, false),
            aaguid: [2; 16],
            label: SECOND_DEVICE.into(),
        };
        file.add_wrap(
            &dek,
            credential,
            pending,
            &HmacSecretOutput::from_bytes(&SECOND_DEVICE_OUTPUT),
        )
        .unwrap();
        Ok(Added {
            file,
            label: SECOND_DEVICE.into(),
        })
    }
}

fn creating_daemon(
    directory: &Directory,
    salt_secret: Option<SaltSecret>,
    change_salt: bool,
) -> (Arc<Daemon>, Arc<CreatingSigner>) {
    let signer = Arc::new(CreatingSigner {
        change_salt,
        ..CreatingSigner::default()
    });
    let (daemon, _) = management_daemon_with(
        directory,
        salt_secret,
        SaltOrigin::Stored,
        Box::new(Arc::clone(&signer)),
    );
    signer.daemon.set(Arc::downgrade(&daemon)).unwrap();
    (daemon, signer)
}

fn keygen_request(comment: &str) -> Vec<u8> {
    keygen_request_for(comment, KeyAlgorithm::MlDsa44Ed25519)
}

fn keygen_request_for(comment: &str, algorithm: KeyAlgorithm) -> Vec<u8> {
    manage::encode_keygen(
        &manage::KeygenRequest {
            comment: comment.into(),
            minimum_devices: 1,
            user_verification: false,
        },
        algorithm,
    )
}

#[test]
fn keygen_writes_the_key_file_and_shows_the_public_key() {
    let directory = Directory::new();
    let (daemon, signer) = creating_daemon(&directory, Some(SaltSecret::from_bytes(&SALT)), false);
    let made = manage::decode_made(
        &management_call(
            &daemon,
            own_peer(),
            KEYGEN_EXTENSION,
            &keygen_request(NEW_KEY_COMMENT),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(signer.created.load(Ordering::SeqCst), 1);
    let (public_key, comment) = PublicKey::from_openssh_line(&made.line).unwrap();
    assert_eq!(comment, NEW_KEY_COMMENT);
    assert_eq!(made.notes.len(), 3, "{:?}", made.notes);
    assert!(made.notes[0].contains("salt-secret export"));
    assert!(made.notes[1].contains(SKIPPED_DEVICE));
    assert_eq!(
        made.notes[2],
        "This security key can decrypt the key: Test Key."
    );
    let path = directory
        .path("state/keys")
        .join(keys::key_file_name(&public_key.fingerprint()));
    assert_eq!(
        fs::metadata(&path).unwrap().mode() & MODE_BITS,
        PRIVATE_FILE_MODE
    );
    let file = KeyFile::from_armored(&fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(file.comment(), NEW_KEY_COMMENT);
    let list =
        manage::decode_list(&management_call(&daemon, own_peer(), LIST_EXTENSION, &[]).unwrap())
            .unwrap();
    assert_eq!(list.keys.len(), 1);
    assert_eq!(list.keys[0].line, made.line);
    assert_eq!(status_of(&daemon).keys, 1);
}

#[test]
fn keygen_is_refused_when_the_salt_secret_changes_meanwhile() {
    let directory = Directory::new();
    let (daemon, _) = creating_daemon(&directory, Some(SaltSecret::from_bytes(&SALT)), true);
    let refusal = management_call(
        &daemon,
        own_peer(),
        KEYGEN_EXTENSION,
        &keygen_request(NEW_KEY_COMMENT),
    )
    .unwrap_err();
    assert!(refusal.contains("salt secret changed"), "{refusal}");
    assert!(
        fs::read_dir(directory.path("state/keys"))
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
    );
    assert_eq!(status_of(&daemon).keys, 0);
}

#[test]
fn keygen_needs_a_salt_secret_a_valid_comment_and_a_permitted_user() {
    let directory = Directory::new();
    let (daemon, signer) = creating_daemon(&directory, None, false);
    let refusal = management_call(
        &daemon,
        own_peer(),
        KEYGEN_EXTENSION,
        &keygen_request(NEW_KEY_COMMENT),
    )
    .unwrap_err();
    assert_eq!(refusal, keys::MISSING_SALT_SECRET);
    let other = Directory::new();
    let (daemon, _) = creating_daemon(&other, Some(SaltSecret::from_bytes(&SALT)), false);
    let refusal = management_call(
        &daemon,
        own_peer(),
        KEYGEN_EXTENSION,
        &keygen_request("bad\ncomment"),
    )
    .unwrap_err();
    assert!(refusal.contains("comment"), "{refusal}");
    let stranger = Peer {
        uid: current_uid() + 1,
        ..own_peer()
    };
    assert_eq!(
        management_call(
            &daemon,
            stranger,
            KEYGEN_EXTENSION,
            &keygen_request(NEW_KEY_COMMENT)
        ),
        Err("failure".into())
    );
    assert_eq!(
        management_call(&daemon, own_peer(), KEYGEN_EXTENSION, &[1]),
        Err("failure".into())
    );
    assert_eq!(signer.created.load(Ordering::SeqCst), 0);
}

#[test]
fn list_and_status_do_not_show_expired_keys() {
    let directory = Directory::new();
    let (daemon, _) = management_daemon(
        &directory,
        Some(SaltSecret::from_bytes(&SALT)),
        SaltOrigin::Stored,
    );
    let expired = add_message(
        &sk_public_key(6),
        "expired",
        &[CONSTRAIN_LIFETIME, 0, 0, 0, 0],
    );
    assert_eq!(
        &daemon.dispatch(&expired, own_peer(), None)[..],
        SUCCESS_REPLY
    );
    assert_eq!(status_of(&daemon).keys, 0);
    let list =
        manage::decode_list(&management_call(&daemon, own_peer(), LIST_EXTENSION, &[]).unwrap())
            .unwrap();
    assert_eq!(list.keys, Vec::new());
}

#[test]
fn unreadable_or_exported_keys_stop_a_new_salt_secret_at_the_start() {
    let directory = Directory::new();
    let state = directory.subdirectory("state");
    assert!(!keys::has_stored_keys(&state));
    let exports = directory.subdirectory("state/exports");
    write_key(
        &exports,
        EXPORTED_KEY,
        &key_file(&SaltSecret::from_bytes(&SALT), 1, "exported"),
    );
    assert!(keys::has_stored_keys(&state));
    fs::remove_file(exports.join(EXPORTED_KEY)).unwrap();
    let keys_directory = directory.subdirectory("state/keys");
    fs::set_permissions(&keys_directory, fs::Permissions::from_mode(NO_ACCESS_MODE)).unwrap();
    let readable = fs::read_dir(&keys_directory).is_ok();
    let found = keys::has_stored_keys(&state);
    fs::set_permissions(&keys_directory, fs::Permissions::from_mode(DIRECTORY_MODE)).unwrap();
    assert!(readable || found);
}

fn import_request(comment: &str, private_key: &str) -> Vec<u8> {
    manage::encode_import(
        &manage::KeygenRequest {
            comment: comment.into(),
            minimum_devices: 1,
            user_verification: false,
        },
        private_key,
    )
    .to_vec()
}

#[test]
fn import_encrypts_a_plaintext_key_one_time() {
    let directory = Directory::new();
    let (daemon, signer) = creating_daemon(&directory, Some(SaltSecret::from_bytes(&SALT)), false);
    let expected = openssh_key::parse(PLAINTEXT_KEY).unwrap();
    let PrivateKey::MlDsa44Ed25519(expected_seed) = &expected.private_key else {
        panic!("the test key is not a composite key");
    };
    let made = manage::decode_made(
        &management_call(
            &daemon,
            own_peer(),
            IMPORT_EXTENSION,
            &import_request("", PLAINTEXT_KEY),
        )
        .unwrap(),
    )
    .unwrap();
    let (public_key, comment) = PublicKey::from_openssh_line(&made.line).unwrap();
    assert_eq!(public_key.to_blob(), expected.public_key.to_blob());
    assert_eq!(comment, expected.comment);
    let path = directory
        .path("state/keys")
        .join(keys::key_file_name(&public_key.fingerprint()));
    let file = KeyFile::from_armored(&fs::read_to_string(&path).unwrap()).unwrap();
    let seed = file
        .decrypt(0, &HmacSecretOutput::from_bytes(&DEVICE_OUTPUT))
        .unwrap();
    assert_eq!(seed.as_bytes(), expected_seed.as_bytes());
    let again = management_call(
        &daemon,
        own_peer(),
        IMPORT_EXTENSION,
        &import_request("other", PLAINTEXT_KEY),
    )
    .unwrap_err();
    assert!(again.contains("already"), "{again}");
    let sk = management_call(
        &daemon,
        own_peer(),
        IMPORT_EXTENSION,
        &import_request("", SK_KEY),
    )
    .unwrap_err();
    assert!(sk.contains("ssh-mldsa44-ed25519"), "{sk}");
    let broken = management_call(
        &daemon,
        own_peer(),
        IMPORT_EXTENSION,
        &import_request("", "not a key"),
    )
    .unwrap_err();
    assert!(broken.contains("isn't usable"), "{broken}");
    assert_eq!(signer.created.load(Ordering::SeqCst), 1);
}

#[test]
fn imported_keys_take_the_given_comment() {
    let directory = Directory::new();
    let (daemon, _) = creating_daemon(&directory, Some(SaltSecret::from_bytes(&SALT)), false);
    let made = manage::decode_made(
        &management_call(
            &daemon,
            own_peer(),
            IMPORT_EXTENSION,
            &import_request("renamed", PLAINTEXT_KEY),
        )
        .unwrap(),
    )
    .unwrap();
    assert!(made.line.ends_with(" renamed"), "{}", made.line);
}

#[test]
fn keygen_does_not_save_a_key_when_the_agent_is_locked_meanwhile() {
    let directory = Directory::new();
    let (daemon, signer) = creating_daemon(&directory, Some(SaltSecret::from_bytes(&SALT)), false);
    signer.lock_agent.store(true, Ordering::SeqCst);
    let error = management_call(
        &daemon,
        own_peer(),
        KEYGEN_EXTENSION,
        &keygen_request(NEW_KEY_COMMENT),
    )
    .unwrap_err();
    assert!(error.contains("locked"), "{error}");
    assert_eq!(signer.created.load(Ordering::SeqCst), 1);
    assert!(
        !fs::read_dir(directory.path("state/keys"))
            .is_ok_and(|mut entries| entries.next().is_some())
    );
}

const SECOND_DEVICE: &str = "Second Key";
const SECOND_DEVICE_OUTPUT: [u8; SECRET_LENGTH] = [0x45; SECRET_LENGTH];
const CHANGED_KEY_TEXT: &str = "changed";

struct Enrolling {
    daemon: Arc<Daemon>,
    signer: Arc<CreatingSigner>,
    original: KeyFile,
    path: PathBuf,
    fingerprint: String,
}

fn enrolling_daemon(directory: &Directory, declared: bool) -> Enrolling {
    let original = key_file(&SaltSecret::from_bytes(&SALT), 1, "enrolled");
    enrolling_daemon_with(directory, declared, original)
}

fn enrolling_daemon_with(directory: &Directory, declared: bool, original: KeyFile) -> Enrolling {
    enrolling_daemon_salted(
        directory,
        declared,
        original,
        Some(SaltSecret::from_bytes(&SALT)),
    )
}

fn enrolling_daemon_salted(
    directory: &Directory,
    declared: bool,
    original: KeyFile,
    salt_secret: Option<SaltSecret>,
) -> Enrolling {
    let salt_id = SaltSecret::from_bytes(&SALT).id();
    let state = directory.subdirectory("state");
    let credentials = directory.subdirectory("credentials");
    let public_key = PublicKey::MlDsa44Ed25519(original.public_key().clone());
    let path = if declared {
        write_key(&credentials, "key-0", &original);
        credentials.join("key-0")
    } else {
        let key_directory = directory.subdirectory("state/keys");
        let name = keys::key_file_name(&public_key.fingerprint());
        write_key(&key_directory, &name, &original);
        key_directory.join(name)
    };
    let (store, problems) = keys::load_with(Some(&credentials), &state, Some(&salt_id));
    let signer = Arc::new(CreatingSigner::default());
    let daemon = Daemon::managed(
        current_uid(),
        BrokerRegistry::new(),
        Box::new(Arc::clone(&signer)),
        Management::new(
            state,
            Some(credentials),
            Arc::new(SaltCell::new(salt_secret)),
            SaltOrigin::Stored,
            store,
            problems,
        ),
    );
    signer.daemon.set(Arc::downgrade(&daemon)).unwrap();
    Enrolling {
        daemon,
        signer,
        original,
        path,
        fingerprint: public_key.fingerprint().to_string(),
    }
}

fn enroll_request(fingerprint: &str) -> Vec<u8> {
    manage::encode_enroll(&manage::EnrollRequest {
        fingerprint: fingerprint.into(),
        user_verification: false,
    })
}

fn read_key_file(path: &Path) -> KeyFile {
    KeyFile::from_armored(&fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn enroll_adds_a_security_key_to_a_key_in_the_state() {
    let directory = Directory::new();
    let enrolling = enrolling_daemon(&directory, false);
    let made = manage::decode_made(
        &management_call(
            &enrolling.daemon,
            own_peer(),
            ENROLL_EXTENSION,
            &enroll_request(&enrolling.fingerprint),
        )
        .unwrap(),
    )
    .unwrap();
    assert!(made.notes[0].contains(SECOND_DEVICE), "{:?}", made.notes);
    let file = read_key_file(&enrolling.path);
    assert_eq!(file.wraps().len(), 2);
    file.decrypt(1, &HmacSecretOutput::from_bytes(&SECOND_DEVICE_OUTPUT))
        .unwrap();
    assert_eq!(
        fs::metadata(&enrolling.path).unwrap().mode() & MODE_BITS,
        PRIVATE_FILE_MODE
    );
    let list = manage::decode_list(
        &management_call(&enrolling.daemon, own_peer(), LIST_EXTENSION, &[]).unwrap(),
    )
    .unwrap();
    assert!(
        list.keys
            .iter()
            .any(|key| key.labels.iter().any(|label| label == SECOND_DEVICE)),
        "{list:?}"
    );
    let unknown = management_call(
        &enrolling.daemon,
        own_peer(),
        ENROLL_EXTENSION,
        &enroll_request("SHA256:unknown"),
    )
    .unwrap_err();
    assert!(unknown.contains("no encrypted key"), "{unknown}");
    assert_eq!(enrolling.signer.added.load(Ordering::SeqCst), 1);
}

#[test]
fn enroll_writes_a_declared_key_to_the_exports() {
    let directory = Directory::new();
    let enrolling = enrolling_daemon(&directory, true);
    let made = manage::decode_made(
        &management_call(
            &enrolling.daemon,
            own_peer(),
            ENROLL_EXTENSION,
            &enroll_request(&enrolling.fingerprint),
        )
        .unwrap(),
    )
    .unwrap();
    assert!(
        made.notes.iter().any(|note| note.contains("exports")),
        "{:?}",
        made.notes
    );
    assert_eq!(read_key_file(&enrolling.path), enrolling.original);
    let public_key = PublicKey::MlDsa44Ed25519(enrolling.original.public_key().clone());
    let export = directory
        .path("state/exports")
        .join(keys::key_file_name(&public_key.fingerprint()));
    assert_eq!(read_key_file(&export).wraps().len(), 2);
    let again = management_call(
        &enrolling.daemon,
        own_peer(),
        ENROLL_EXTENSION,
        &enroll_request(&enrolling.fingerprint),
    )
    .unwrap_err();
    assert!(again.contains("exists"), "{again}");
}

#[test]
fn enroll_does_not_replace_a_changed_key_file() {
    let directory = Directory::new();
    let enrolling = enrolling_daemon(&directory, false);
    enrolling.signer.change_file.store(true, Ordering::SeqCst);
    let error = management_call(
        &enrolling.daemon,
        own_peer(),
        ENROLL_EXTENSION,
        &enroll_request(&enrolling.fingerprint),
    )
    .unwrap_err();
    assert!(error.contains("changed"), "{error}");
    assert_eq!(
        fs::read_to_string(&enrolling.path).unwrap(),
        CHANGED_KEY_TEXT
    );
}

#[test]
fn enroll_does_not_change_the_key_file_when_the_agent_is_locked_meanwhile() {
    let directory = Directory::new();
    let enrolling = enrolling_daemon(&directory, false);
    enrolling.signer.lock_agent.store(true, Ordering::SeqCst);
    let error = management_call(
        &enrolling.daemon,
        own_peer(),
        ENROLL_EXTENSION,
        &enroll_request(&enrolling.fingerprint),
    )
    .unwrap_err();
    assert!(error.contains("locked"), "{error}");
    assert_eq!(read_key_file(&enrolling.path), enrolling.original);
}

const FIRST_ADDED_CREDENTIAL: usize = 16;
const REFUSED_PROOF: &str = "no security key was touched";

fn two_wraps(file: &KeyFile, second_label: &str) -> KeyFile {
    let mut file = file.clone();
    let salt_secret = SaltSecret::from_bytes(&SALT);
    let dek = file
        .unwrap_dek(0, &HmacSecretOutput::from_bytes(&DEVICE_OUTPUT))
        .unwrap();
    let pending = file.prepare_wrap(&salt_secret).unwrap();
    let credential = Credential {
        rp_id: RP_ID.into(),
        credential_id: vec![4; 64].into(),
        flags: WrapFlags::new(false, false),
        aaguid: [2; 16],
        label: second_label.into(),
    };
    file.add_wrap(
        &dek,
        credential,
        pending,
        &HmacSecretOutput::from_bytes(&SECOND_DEVICE_OUTPUT),
    )
    .unwrap();
    file
}

fn two_wrap_daemon(directory: &Directory, declared: bool, second_label: &str) -> Enrolling {
    let salt_secret = SaltSecret::from_bytes(&SALT);
    let original = two_wraps(&key_file(&salt_secret, 1, "enrolled"), second_label);
    enrolling_daemon_with(directory, declared, original)
}

fn unenroll_request(fingerprint: &str, security_key: &str) -> Vec<u8> {
    manage::encode_unenroll(&manage::UnenrollRequest {
        fingerprint: fingerprint.into(),
        security_key: security_key.into(),
    })
}

#[test]
fn unenroll_removes_one_security_key_after_a_proof_with_another() {
    let directory = Directory::new();
    let enrolling = two_wrap_daemon(&directory, false, SECOND_DEVICE);
    let made = manage::decode_made(
        &management_call(
            &enrolling.daemon,
            own_peer(),
            UNENROLL_EXTENSION,
            &unenroll_request(&enrolling.fingerprint, SECOND_DEVICE),
        )
        .unwrap(),
    )
    .unwrap();
    assert!(made.notes[0].contains(SECOND_DEVICE), "{:?}", made.notes);
    assert_eq!(*enrolling.signer.proved.lock().unwrap(), [1]);
    let file = read_key_file(&enrolling.path);
    assert_eq!(file.wraps().len(), 1);
    assert_eq!(&*file.wraps()[0].credential.label, "Test Key");
    let last = management_call(
        &enrolling.daemon,
        own_peer(),
        UNENROLL_EXTENSION,
        &unenroll_request(&enrolling.fingerprint, "1"),
    )
    .unwrap_err();
    assert!(last.contains("delete"), "{last}");
}

#[test]
fn unenroll_finds_security_keys_by_position_when_names_are_the_same() {
    let directory = Directory::new();
    let enrolling = two_wrap_daemon(&directory, false, "Test Key");
    let same = management_call(
        &enrolling.daemon,
        own_peer(),
        UNENROLL_EXTENSION,
        &unenroll_request(&enrolling.fingerprint, "Test Key"),
    )
    .unwrap_err();
    assert!(same.contains("number"), "{same}");
    for unknown in ["3", "0", "Other"] {
        let error = management_call(
            &enrolling.daemon,
            own_peer(),
            UNENROLL_EXTENSION,
            &unenroll_request(&enrolling.fingerprint, unknown),
        )
        .unwrap_err();
        assert!(error.contains("name or number"), "{error}");
    }
    management_call(
        &enrolling.daemon,
        own_peer(),
        UNENROLL_EXTENSION,
        &unenroll_request(&enrolling.fingerprint, "1"),
    )
    .unwrap();
    let file = read_key_file(&enrolling.path);
    assert_eq!(file.wraps().len(), 1);
    file.decrypt(0, &HmacSecretOutput::from_bytes(&SECOND_DEVICE_OUTPUT))
        .unwrap();
}

#[test]
fn unenroll_keeps_the_file_without_a_proof_or_after_a_change() {
    let directory = Directory::new();
    let enrolling = two_wrap_daemon(&directory, false, SECOND_DEVICE);
    enrolling.signer.refuse_proof.store(true, Ordering::SeqCst);
    let refused = management_call(
        &enrolling.daemon,
        own_peer(),
        UNENROLL_EXTENSION,
        &unenroll_request(&enrolling.fingerprint, SECOND_DEVICE),
    )
    .unwrap_err();
    assert_eq!(refused, REFUSED_PROOF);
    assert_eq!(read_key_file(&enrolling.path), enrolling.original);
    enrolling.signer.refuse_proof.store(false, Ordering::SeqCst);
    enrolling.signer.change_file.store(true, Ordering::SeqCst);
    let changed = management_call(
        &enrolling.daemon,
        own_peer(),
        UNENROLL_EXTENSION,
        &unenroll_request(&enrolling.fingerprint, SECOND_DEVICE),
    )
    .unwrap_err();
    assert!(changed.contains("changed"), "{changed}");
    assert_eq!(
        fs::read_to_string(&enrolling.path).unwrap(),
        CHANGED_KEY_TEXT
    );
}

#[test]
fn unenroll_writes_a_declared_key_to_the_exports() {
    let directory = Directory::new();
    let enrolling = two_wrap_daemon(&directory, true, SECOND_DEVICE);
    management_call(
        &enrolling.daemon,
        own_peer(),
        UNENROLL_EXTENSION,
        &unenroll_request(&enrolling.fingerprint, SECOND_DEVICE),
    )
    .unwrap();
    assert_eq!(read_key_file(&enrolling.path), enrolling.original);
    let public_key = PublicKey::MlDsa44Ed25519(enrolling.original.public_key().clone());
    let export = directory
        .path("state/exports")
        .join(keys::key_file_name(&public_key.fingerprint()));
    assert_eq!(read_key_file(&export).wraps().len(), 1);
    let exported = manage::decode_text(
        &management_call(
            &enrolling.daemon,
            own_peer(),
            EXPORT_EXTENSION,
            &manage::encode_fingerprint(&enrolling.fingerprint),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(exported, fs::read_to_string(&export).unwrap());
}

#[test]
fn delete_removes_a_key_after_a_proof() {
    let directory = Directory::new();
    let enrolling = enrolling_daemon(&directory, false);
    let exported = manage::decode_text(
        &management_call(
            &enrolling.daemon,
            own_peer(),
            EXPORT_EXTENSION,
            &manage::encode_fingerprint(&enrolling.fingerprint),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(exported, enrolling.original.to_armored());
    enrolling.signer.refuse_proof.store(true, Ordering::SeqCst);
    assert_eq!(
        management_call(
            &enrolling.daemon,
            own_peer(),
            DELETE_EXTENSION,
            &manage::encode_fingerprint(&enrolling.fingerprint),
        )
        .unwrap_err(),
        REFUSED_PROOF
    );
    assert!(enrolling.path.exists());
    enrolling.signer.refuse_proof.store(false, Ordering::SeqCst);
    let made = manage::decode_made(
        &management_call(
            &enrolling.daemon,
            own_peer(),
            DELETE_EXTENSION,
            &manage::encode_fingerprint(&enrolling.fingerprint),
        )
        .unwrap(),
    )
    .unwrap();
    assert!(made.notes[0].contains("Deleted"), "{:?}", made.notes);
    assert!(!enrolling.path.exists());
    assert_eq!(*enrolling.signer.proved.lock().unwrap(), [1, 1, 1]);
    let list = manage::decode_list(
        &management_call(&enrolling.daemon, own_peer(), LIST_EXTENSION, &[]).unwrap(),
    )
    .unwrap();
    assert_eq!(list.keys, Vec::new());
    let gone = management_call(
        &enrolling.daemon,
        own_peer(),
        EXPORT_EXTENSION,
        &manage::encode_fingerprint(&enrolling.fingerprint),
    )
    .unwrap_err();
    assert!(gone.contains("no encrypted key"), "{gone}");
}

#[test]
fn root_deletes_a_key_without_a_proof() {
    let directory = Directory::new();
    let enrolling = enrolling_daemon(&directory, false);
    enrolling.signer.refuse_proof.store(true, Ordering::SeqCst);
    management_call(
        &enrolling.daemon,
        root_peer(),
        DELETE_EXTENSION,
        &manage::encode_fingerprint(&enrolling.fingerprint),
    )
    .unwrap();
    assert!(!enrolling.path.exists());
    assert_eq!(
        *enrolling.signer.proved.lock().unwrap(),
        Vec::<usize>::new()
    );
}

#[test]
fn delete_removes_only_the_export_of_a_declared_key() {
    let directory = Directory::new();
    let enrolling = enrolling_daemon(&directory, true);
    let refused = management_call(
        &enrolling.daemon,
        own_peer(),
        DELETE_EXTENSION,
        &manage::encode_fingerprint(&enrolling.fingerprint),
    )
    .unwrap_err();
    assert!(refused.contains("configuration"), "{refused}");
    management_call(
        &enrolling.daemon,
        own_peer(),
        ENROLL_EXTENSION,
        &enroll_request(&enrolling.fingerprint),
    )
    .unwrap();
    let public_key = PublicKey::MlDsa44Ed25519(enrolling.original.public_key().clone());
    let export = directory
        .path("state/exports")
        .join(keys::key_file_name(&public_key.fingerprint()));
    assert!(export.exists());
    let made = manage::decode_made(
        &management_call(
            &enrolling.daemon,
            own_peer(),
            DELETE_EXTENSION,
            &manage::encode_fingerprint(&enrolling.fingerprint),
        )
        .unwrap(),
    )
    .unwrap();
    assert!(!export.exists());
    assert!(enrolling.path.exists());
    assert!(
        made.notes.iter().any(|note| note.contains("configuration")),
        "{:?}",
        made.notes
    );
}

#[test]
fn parallel_management_requests_lose_no_key_and_no_security_key() {
    let directory = Directory::new();
    let enrolling = two_wrap_daemon(&directory, false, SECOND_DEVICE);
    let salt_text = text_payload(
        &management_call(&enrolling.daemon, root_peer(), SALT_EXPORT_EXTENSION, &[]).unwrap(),
    );
    let daemon = &enrolling.daemon;
    let fingerprint = &enrolling.fingerprint;
    let made: Vec<String> = std::thread::scope(|scope| {
        let keygen = scope.spawn(|| {
            (0..PARALLEL_ROUNDS)
                .map(|round| {
                    let made = manage::decode_made(
                        &management_call(
                            daemon,
                            own_peer(),
                            KEYGEN_EXTENSION,
                            &keygen_request(&format!("parallel{round}")),
                        )
                        .unwrap(),
                    )
                    .unwrap();
                    made.line
                })
                .collect::<Vec<String>>()
        });
        let enroll = scope.spawn(|| {
            for _ in 0..PARALLEL_ROUNDS {
                let _ = management_call(
                    daemon,
                    own_peer(),
                    ENROLL_EXTENSION,
                    &enroll_request(fingerprint),
                );
            }
        });
        let salt = scope.spawn(|| {
            for _ in 0..PARALLEL_ROUNDS {
                management_call(
                    daemon,
                    root_peer(),
                    SALT_IMPORT_EXTENSION,
                    &salt_request(&salt_text),
                )
                .unwrap();
                let _ = management_call(daemon, own_peer(), LIST_EXTENSION, &[]);
            }
        });
        enroll.join().unwrap();
        salt.join().unwrap();
        keygen.join().unwrap()
    });
    for line in &made {
        let (public_key, _) = PublicKey::from_openssh_line(line).unwrap();
        let path = directory
            .path("state/keys")
            .join(keys::key_file_name(&public_key.fingerprint()));
        assert_eq!(read_key_file(&path).wraps().len(), 1);
    }
    let enrolled = read_key_file(&enrolling.path);
    assert!(enrolled.wraps().len() >= 2);
    let list =
        manage::decode_list(&management_call(daemon, own_peer(), LIST_EXTENSION, &[]).unwrap())
            .unwrap();
    assert_eq!(list.keys.len(), PARALLEL_ROUNDS + 1);
    management_call(
        daemon,
        root_peer(),
        DELETE_EXTENSION,
        &manage::encode_fingerprint(fingerprint),
    )
    .unwrap();
    assert!(!enrolling.path.exists());
}

const PARALLEL_ROUNDS: usize = 4;

#[test]
fn enroll_loads_a_changed_key_file_before_a_touch() {
    let directory = Directory::new();
    let enrolling = enrolling_daemon(&directory, false);
    let mut changed = enrolling.original.clone();
    let dek = changed
        .unwrap_dek(0, &HmacSecretOutput::from_bytes(&DEVICE_OUTPUT))
        .unwrap();
    let salt_secret = SaltSecret::from_bytes(&SALT);
    let pending = changed.prepare_wrap(&salt_secret).unwrap();
    changed
        .add_wrap(
            &dek,
            Credential {
                rp_id: RP_ID.into(),
                credential_id: vec![9; 64].into(),
                flags: WrapFlags::new(false, false),
                aaguid: [3; 16],
                label: "Restored Key".into(),
            },
            pending,
            &HmacSecretOutput::from_bytes(&SECOND_DEVICE_OUTPUT),
        )
        .unwrap();
    write_key(
        enrolling.path.parent().unwrap(),
        enrolling.path.file_name().unwrap().to_str().unwrap(),
        &changed,
    );
    let error = management_call(
        &enrolling.daemon,
        own_peer(),
        ENROLL_EXTENSION,
        &enroll_request(&enrolling.fingerprint),
    )
    .unwrap_err();
    assert!(error.contains("changed"), "{error}");
    assert_eq!(enrolling.signer.added.load(Ordering::SeqCst), 0);
    management_call(
        &enrolling.daemon,
        own_peer(),
        ENROLL_EXTENSION,
        &enroll_request(&enrolling.fingerprint),
    )
    .unwrap();
    assert_eq!(read_key_file(&enrolling.path).wraps().len(), 3);
}

fn enrolled_fingerprint(enrolling: &Enrolling) -> crate::key::Fingerprint {
    PublicKey::MlDsa44Ed25519(enrolling.original.public_key().clone()).fingerprint()
}

fn export_path(directory: &Directory, enrolling: &Enrolling) -> PathBuf {
    directory
        .subdirectory("state/exports")
        .join(keys::key_file_name(&enrolled_fingerprint(enrolling)))
}

fn key_call(enrolling: &Enrolling, extension: &str, contents: &[u8]) -> Result<Vec<u8>, String> {
    management_call(&enrolling.daemon, own_peer(), extension, contents)
}

#[test]
fn unenroll_and_delete_forget_the_tickets_of_the_key() {
    let directory = Directory::new();
    let enrolling = two_wrap_daemon(&directory, false, SECOND_DEVICE);
    let fingerprint = enrolled_fingerprint(&enrolling);
    key_call(
        &enrolling,
        UNENROLL_EXTENSION,
        &unenroll_request(&enrolling.fingerprint, SECOND_DEVICE),
    )
    .unwrap();
    assert_eq!(
        *enrolling.signer.forgotten.lock().unwrap(),
        [Forget::Key(fingerprint)]
    );
    key_call(
        &enrolling,
        DELETE_EXTENSION,
        &manage::encode_fingerprint(&enrolling.fingerprint),
    )
    .unwrap();
    assert_eq!(
        *enrolling.signer.forgotten.lock().unwrap(),
        [Forget::Key(fingerprint), Forget::Key(fingerprint)]
    );
}

#[test]
fn unenroll_and_delete_stop_when_the_agent_is_locked_during_the_proof() {
    let directory = Directory::new();
    let enrolling = two_wrap_daemon(&directory, false, SECOND_DEVICE);
    enrolling.signer.lock_agent.store(true, Ordering::SeqCst);
    let refused = key_call(
        &enrolling,
        UNENROLL_EXTENSION,
        &unenroll_request(&enrolling.fingerprint, SECOND_DEVICE),
    )
    .unwrap_err();
    assert!(refused.contains("locked"), "{refused}");
    assert_eq!(read_key_file(&enrolling.path), enrolling.original);
    let other = Directory::new();
    let deleting = enrolling_daemon(&other, false);
    deleting.signer.lock_agent.store(true, Ordering::SeqCst);
    let refused = key_call(
        &deleting,
        DELETE_EXTENSION,
        &manage::encode_fingerprint(&deleting.fingerprint),
    )
    .unwrap_err();
    assert!(refused.contains("locked"), "{refused}");
    assert!(deleting.path.exists());
    assert_eq!(*deleting.signer.forgotten.lock().unwrap(), [Forget::All]);
}

#[test]
fn unenroll_stops_when_the_salt_secret_changes_during_the_proof() {
    let directory = Directory::new();
    let enrolling = two_wrap_daemon(&directory, false, SECOND_DEVICE);
    enrolling
        .signer
        .change_salt_in_proof
        .store(true, Ordering::SeqCst);
    let refused = key_call(
        &enrolling,
        UNENROLL_EXTENSION,
        &unenroll_request(&enrolling.fingerprint, SECOND_DEVICE),
    )
    .unwrap_err();
    assert!(refused.contains("salt secret changed"), "{refused}");
    assert!(!enrolling.path.exists());
}

#[test]
fn unenroll_checks_the_key_file_before_the_touch() {
    let directory = Directory::new();
    let enrolling = two_wrap_daemon(&directory, false, SECOND_DEVICE);
    fs::write(&enrolling.path, CHANGED_KEY_TEXT).unwrap();
    let refused = key_call(
        &enrolling,
        UNENROLL_EXTENSION,
        &unenroll_request(&enrolling.fingerprint, SECOND_DEVICE),
    )
    .unwrap_err();
    assert!(refused.contains("changed"), "{refused}");
    assert_eq!(
        *enrolling.signer.proved.lock().unwrap(),
        Vec::<usize>::new()
    );
}

#[test]
fn unenroll_accepts_only_digits_as_a_number() {
    let directory = Directory::new();
    let enrolling = two_wrap_daemon(&directory, false, SECOND_DEVICE);
    let refused = key_call(
        &enrolling,
        UNENROLL_EXTENSION,
        &unenroll_request(&enrolling.fingerprint, "+2"),
    )
    .unwrap_err();
    assert!(refused.contains("name or number"), "{refused}");
    assert_eq!(read_key_file(&enrolling.path), enrolling.original);
}

#[test]
fn export_needs_a_proof() {
    let directory = Directory::new();
    let enrolling = enrolling_daemon(&directory, false);
    enrolling.signer.refuse_proof.store(true, Ordering::SeqCst);
    let refused = key_call(
        &enrolling,
        EXPORT_EXTENSION,
        &manage::encode_fingerprint(&enrolling.fingerprint),
    )
    .unwrap_err();
    assert_eq!(refused, REFUSED_PROOF);
    assert_eq!(*enrolling.signer.proved.lock().unwrap(), [1]);
}

#[test]
fn export_needs_the_salt_secret() {
    let directory = Directory::new();
    let original = key_file(&SaltSecret::from_bytes(&SALT), 1, "enrolled");
    let enrolling = enrolling_daemon_salted(&directory, false, original, None);
    let refused = key_call(
        &enrolling,
        EXPORT_EXTENSION,
        &manage::encode_fingerprint(&enrolling.fingerprint),
    )
    .unwrap_err();
    assert_eq!(refused, keys::MISSING_SALT_SECRET);
    assert_eq!(
        *enrolling.signer.proved.lock().unwrap(),
        Vec::<usize>::new()
    );
}

#[test]
fn export_stops_when_the_agent_is_locked_during_the_proof() {
    let directory = Directory::new();
    let enrolling = enrolling_daemon(&directory, false);
    enrolling.signer.lock_agent.store(true, Ordering::SeqCst);
    let refused = key_call(
        &enrolling,
        EXPORT_EXTENSION,
        &manage::encode_fingerprint(&enrolling.fingerprint),
    )
    .unwrap_err();
    assert!(refused.contains("locked"), "{refused}");
}

#[test]
fn root_exports_a_key_without_a_proof() {
    let directory = Directory::new();
    let enrolling = enrolling_daemon(&directory, false);
    enrolling.signer.refuse_proof.store(true, Ordering::SeqCst);
    let exported = manage::decode_text(
        &management_call(
            &enrolling.daemon,
            root_peer(),
            EXPORT_EXTENSION,
            &manage::encode_fingerprint(&enrolling.fingerprint),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(exported, enrolling.original.to_armored());
    assert_eq!(
        *enrolling.signer.proved.lock().unwrap(),
        Vec::<usize>::new()
    );
}

#[test]
fn export_proves_with_the_exported_file() {
    let directory = Directory::new();
    let enrolling = two_wrap_daemon(&directory, true, SECOND_DEVICE);
    management_call(
        &enrolling.daemon,
        own_peer(),
        UNENROLL_EXTENSION,
        &unenroll_request(&enrolling.fingerprint, SECOND_DEVICE),
    )
    .unwrap();
    enrolling.signer.proved.lock().unwrap().clear();
    key_call(
        &enrolling,
        EXPORT_EXTENSION,
        &manage::encode_fingerprint(&enrolling.fingerprint),
    )
    .unwrap();
    assert_eq!(*enrolling.signer.proved.lock().unwrap(), [1]);
}

#[test]
fn export_refuses_an_exported_file_with_another_key() {
    let directory = Directory::new();
    let enrolling = enrolling_daemon(&directory, false);
    let path = export_path(&directory, &enrolling);
    fs::write(
        &path,
        key_file(&SaltSecret::from_bytes(&SALT), 2, "other").to_armored(),
    )
    .unwrap();
    let refused = key_call(
        &enrolling,
        EXPORT_EXTENSION,
        &manage::encode_fingerprint(&enrolling.fingerprint),
    )
    .unwrap_err();
    assert!(refused.contains("another key"), "{refused}");
}

#[test]
fn declared_keys_are_checked_before_a_touch() {
    let directory = Directory::new();
    let enrolling = two_wrap_daemon(&directory, true, SECOND_DEVICE);
    let path = export_path(&directory, &enrolling);
    fs::write(&path, enrolling.original.to_armored()).unwrap();
    let refused = key_call(
        &enrolling,
        UNENROLL_EXTENSION,
        &unenroll_request(&enrolling.fingerprint, SECOND_DEVICE),
    )
    .unwrap_err();
    assert!(refused.contains("exists"), "{refused}");
    let refused = key_call(
        &enrolling,
        ENROLL_EXTENSION,
        &enroll_request(&enrolling.fingerprint),
    )
    .unwrap_err();
    assert!(refused.contains("exists"), "{refused}");
    assert_eq!(enrolling.signer.added.load(Ordering::SeqCst), 0);
    let other = Directory::new();
    let declared = enrolling_daemon(&other, true);
    let refused = key_call(
        &declared,
        DELETE_EXTENSION,
        &manage::encode_fingerprint(&declared.fingerprint),
    )
    .unwrap_err();
    assert!(refused.contains("configuration"), "{refused}");
    assert_eq!(
        *enrolling.signer.proved.lock().unwrap(),
        Vec::<usize>::new()
    );
    assert_eq!(*declared.signer.proved.lock().unwrap(), Vec::<usize>::new());
}

#[test]
fn delete_of_a_declared_key_removes_its_copy_in_the_state() {
    let directory = Directory::new();
    let enrolling = enrolling_daemon(&directory, true);
    let copy = directory
        .subdirectory("state/keys")
        .join(keys::key_file_name(&enrolled_fingerprint(&enrolling)));
    fs::write(&copy, enrolling.original.to_armored()).unwrap();
    let made = manage::decode_made(
        &key_call(
            &enrolling,
            DELETE_EXTENSION,
            &manage::encode_fingerprint(&enrolling.fingerprint),
        )
        .unwrap(),
    )
    .unwrap();
    assert!(!copy.exists());
    assert!(enrolling.path.exists());
    assert!(
        made.notes.iter().any(|note| note.contains("configuration")),
        "{:?}",
        made.notes
    );
    let other_key = directory
        .subdirectory("state/keys")
        .join(keys::key_file_name(&enrolled_fingerprint(&enrolling)));
    fs::write(
        &other_key,
        key_file(&SaltSecret::from_bytes(&SALT), 3, "other").to_armored(),
    )
    .unwrap();
    let refused = key_call(
        &enrolling,
        DELETE_EXTENSION,
        &manage::encode_fingerprint(&enrolling.fingerprint),
    )
    .unwrap_err();
    assert!(refused.contains("configuration"), "{refused}");
    assert!(other_key.exists());
}

fn probe_in_forget(enrolling: &Enrolling) {
    *enrolling.signer.probe_in_forget.lock().unwrap() = Some(PublicKey::MlDsa44Ed25519(
        enrolling.original.public_key().clone(),
    ));
}

#[test]
fn tickets_are_forgotten_after_the_reload() {
    let directory = Directory::new();
    let enrolling = two_wrap_daemon(&directory, false, SECOND_DEVICE);
    probe_in_forget(&enrolling);
    key_call(
        &enrolling,
        UNENROLL_EXTENSION,
        &unenroll_request(&enrolling.fingerprint, SECOND_DEVICE),
    )
    .unwrap();
    assert_eq!(*enrolling.signer.signed_wraps.lock().unwrap(), [1]);
    probe_in_forget(&enrolling);
    key_call(
        &enrolling,
        DELETE_EXTENSION,
        &manage::encode_fingerprint(&enrolling.fingerprint),
    )
    .unwrap();
    assert_eq!(*enrolling.signer.signed_wraps.lock().unwrap(), [1]);
}

#[test]
fn a_failed_removal_names_the_removed_files_and_still_reloads() {
    let directory = Directory::new();
    let enrolling = enrolling_daemon(&directory, false);
    let exports = directory.subdirectory("state/exports");
    let export = export_path(&directory, &enrolling);
    fs::write(&export, enrolling.original.to_armored()).unwrap();
    fs::set_permissions(
        &exports,
        fs::Permissions::from_mode(READ_ONLY_DIRECTORY_MODE),
    )
    .unwrap();
    let refused = key_call(
        &enrolling,
        DELETE_EXTENSION,
        &manage::encode_fingerprint(&enrolling.fingerprint),
    )
    .unwrap_err();
    fs::set_permissions(&exports, fs::Permissions::from_mode(PRIVATE_DIRECTORY_MODE)).unwrap();
    assert!(
        refused.contains(&format!("Deleted the file {}.", enrolling.path.display())),
        "{refused}"
    );
    assert!(refused.contains("Can't delete the file"), "{refused}");
    assert!(!enrolling.path.exists());
    assert!(export.exists());
    assert_eq!(
        *enrolling.signer.forgotten.lock().unwrap(),
        [Forget::Key(enrolled_fingerprint(&enrolling))]
    );
    let list = manage::decode_list(&key_call(&enrolling, LIST_EXTENSION, &[]).unwrap()).unwrap();
    assert_eq!(list.keys, Vec::new());
}

#[test]
fn delete_checks_the_key_file_before_the_touch() {
    let directory = Directory::new();
    let enrolling = two_wrap_daemon(&directory, false, SECOND_DEVICE);
    write_key(
        enrolling.path.parent().unwrap(),
        enrolling.path.file_name().unwrap().to_str().unwrap(),
        &key_file(&SaltSecret::from_bytes(&SALT), 1, "enrolled"),
    );
    let refused = key_call(
        &enrolling,
        DELETE_EXTENSION,
        &manage::encode_fingerprint(&enrolling.fingerprint),
    )
    .unwrap_err();
    assert!(refused.contains("changed"), "{refused}");
    assert_eq!(
        *enrolling.signer.proved.lock().unwrap(),
        Vec::<usize>::new()
    );
    assert!(enrolling.path.exists());
    enrolling.signer.change_file.store(true, Ordering::SeqCst);
    let refused = key_call(
        &enrolling,
        DELETE_EXTENSION,
        &manage::encode_fingerprint(&enrolling.fingerprint),
    )
    .unwrap_err();
    assert!(refused.contains("changed"), "{refused}");
    assert_eq!(
        fs::read_to_string(&enrolling.path).unwrap(),
        CHANGED_KEY_TEXT
    );
}

#[test]
fn delete_keeps_an_exported_file_with_another_key() {
    let directory = Directory::new();
    let enrolling = enrolling_daemon(&directory, false);
    let export = export_path(&directory, &enrolling);
    fs::write(
        &export,
        key_file(&SaltSecret::from_bytes(&SALT), 2, "other").to_armored(),
    )
    .unwrap();
    key_call(
        &enrolling,
        DELETE_EXTENSION,
        &manage::encode_fingerprint(&enrolling.fingerprint),
    )
    .unwrap();
    assert!(!enrolling.path.exists());
    assert!(export.exists());
}

#[test]
fn delete_names_an_exported_file_that_it_keeps() {
    let directory = Directory::new();
    let enrolling = enrolling_daemon(&directory, false);
    let export = export_path(&directory, &enrolling);
    fs::write(&export, "not a key file").unwrap();
    let reply = key_call(
        &enrolling,
        DELETE_EXTENSION,
        &manage::encode_fingerprint(&enrolling.fingerprint),
    )
    .unwrap();
    assert!(
        String::from_utf8_lossy(&reply).contains(&format!(
            "Kept the file {} because it doesn't contain this key.",
            export.display()
        )),
        "{}",
        String::from_utf8_lossy(&reply)
    );
    assert!(export.exists());
}

fn identity_names(daemon: &Daemon, session: &mut Session) -> Vec<String> {
    let answer = daemon.dispatch_on(&[REQUEST_IDENTITIES], peer(), None, session);
    let mut reader = Reader::new(&answer[4..]);
    assert_eq!(reader.u8(), Ok(IDENTITIES_ANSWER));
    let count = reader.u32().unwrap();
    (0..count)
        .map(|_| {
            reader.string().unwrap();
            reader.str().unwrap().to_owned()
        })
        .collect()
}

#[test]
fn destination_constrained_keys_are_listed_and_used_only_for_their_hosts() {
    use crate::agent::destination::testing::{
        SESSION_A, SESSION_B, constraint, destination, hop, host, origin, session, userauth,
    };
    let (daemon, signer) = managed_daemon();
    let a = host(1);
    let b = host(2);
    let key = sk_public_key(6);
    let restricted = constraint(&[destination(
        &origin(),
        &hop("alice", "a.example", &[(&a.blob, false)]),
    )]);
    assert_eq!(
        &daemon.dispatch(&add_message(&key, "constrained", &restricted), peer(), None)[..],
        SUCCESS_REPLY
    );
    let constrained = "constrained".to_owned();
    assert!(identity_names(&daemon, &mut Session::default()).contains(&constrained));
    let mut at_b = session(&[(&b.blob, &b, SESSION_B, false)]);
    let names = identity_names(&daemon, &mut at_b);
    assert!(!names.contains(&constrained), "{names:?}");
    assert_eq!(names.len(), 1);
    let mut at_a = session(&[(&a.blob, &a, SESSION_A, false)]);
    assert!(identity_names(&daemon, &mut at_a).contains(&constrained));
    let login = sign_message(&key, &userauth(&key, SESSION_A, "alice", None));
    let reply = daemon.dispatch_on(&login, peer(), None, &mut at_a);
    assert_eq!(Reader::new(&reply[4..]).u8(), Ok(SIGN_RESPONSE));
    let other_user = sign_message(&key, &userauth(&key, SESSION_A, "bob", None));
    assert_eq!(
        &daemon.dispatch_on(&other_user, peer(), None, &mut at_a)[..],
        FAILURE_REPLY
    );
    let data = sshsig::signed_data_for_message("git", HashAlgorithm::Sha512, b"commit");
    assert_eq!(
        &daemon.dispatch_on(&sign_message(&key, &data), peer(), None, &mut at_a)[..],
        FAILURE_REPLY
    );
    let at_b_login = sign_message(&key, &userauth(&key, SESSION_B, "alice", None));
    assert_eq!(
        &daemon.dispatch_on(&at_b_login, peer(), None, &mut at_b)[..],
        FAILURE_REPLY
    );
    assert_eq!(signer.purposes.lock().unwrap().len(), 1);
}

fn sk_certificate_message(
    certificate: &[u8],
    key: &PublicKey,
    comment: &str,
    constraints: &[u8],
) -> Vec<u8> {
    let PublicKey::SkEd25519 { key, application } = key else {
        panic!("the test key is not an sk key");
    };
    let mut message = vec![ADD_ID_CONSTRAINED];
    message.put_str(crate::key::SK_ED25519_CERTIFICATE_ALGORITHM);
    message.put_string(certificate);
    message.put_string(key);
    message.put_str(application);
    message.put_u8(1);
    message.put_string(b"handle");
    message.put_string(&[]);
    message.put_str(comment);
    message.extend_from_slice(constraints);
    message
}

#[test]
fn security_key_certificates_are_added_listed_used_and_removed() {
    use crate::agent::destination::testing::{
        CertificateFields, SESSION_A, certificate_for, constraint, destination, hop, host, origin,
        session, userauth,
    };
    let (daemon, signer) = managed_daemon();
    let key = sk_public_key(7);
    let authority = host(9);
    let user_fields = CertificateFields {
        host: false,
        ..CertificateFields::default()
    };
    let certificate = certificate_for(&key, &authority, &user_fields);
    let certified = PublicKey::from_blob(&certificate).unwrap();
    let wrong_key = sk_certificate_message(&certificate, &sk_public_key(8), "wrong", &[]);
    assert_eq!(
        &daemon.dispatch(&wrong_key, peer(), None)[..],
        FAILURE_REPLY
    );
    let host_certificate = certificate_for(&key, &authority, &CertificateFields::default());
    let host_type = sk_certificate_message(&host_certificate, &key, "host", &[]);
    assert_eq!(
        &daemon.dispatch(&host_type, peer(), None)[..],
        FAILURE_REPLY
    );
    let added = sk_certificate_message(&certificate, &key, "certified", &[]);
    assert_eq!(&daemon.dispatch(&added, peer(), None)[..], SUCCESS_REPLY);
    assert!(listed(&daemon, peer()).contains(&"certified".to_owned()));
    let reply = daemon.dispatch(&sign_message(&certified, b"data"), peer(), None);
    assert_eq!(Reader::new(&reply[4..]).u8(), Ok(SIGN_RESPONSE));
    assert_eq!(signer.purposes.lock().unwrap().len(), 1);
    let mut remove = vec![REMOVE_IDENTITY];
    remove.put_string(&certificate);
    assert_eq!(&daemon.dispatch(&remove, peer(), None)[..], SUCCESS_REPLY);
    assert!(!listed(&daemon, peer()).contains(&"certified".to_owned()));

    let a = host(1);
    let restricted = constraint(&[destination(
        &origin(),
        &hop("alice", "a.example", &[(&a.blob, false)]),
    )]);
    let constrained = sk_certificate_message(&certificate, &key, "constrained", &restricted);
    assert_eq!(
        &daemon.dispatch(&constrained, peer(), None)[..],
        SUCCESS_REPLY
    );
    let mut at_a = session(&[(&a.blob, &a, SESSION_A, false)]);
    let login = sign_message(&certified, &userauth(&certified, SESSION_A, "alice", None));
    let reply = daemon.dispatch_on(&login, peer(), None, &mut at_a);
    assert_eq!(Reader::new(&reply[4..]).u8(), Ok(SIGN_RESPONSE));
    let other_user = sign_message(&certified, &userauth(&certified, SESSION_A, "bob", None));
    assert_eq!(
        &daemon.dispatch_on(&other_user, peer(), None, &mut at_a)[..],
        FAILURE_REPLY
    );
}

#[test]
fn two_certificates_of_one_key_are_separate_identities() {
    use crate::agent::destination::testing::{CertificateFields, certificate_for, host};
    let (daemon, _signer) = managed_daemon();
    let key = sk_public_key(7);
    let authority = host(9);
    let for_alice = certificate_for(
        &key,
        &authority,
        &CertificateFields {
            principals: &["alice"],
            host: false,
            ..CertificateFields::default()
        },
    );
    let for_bob = certificate_for(
        &key,
        &authority,
        &CertificateFields {
            principals: &["bob"],
            host: false,
            ..CertificateFields::default()
        },
    );
    for (certificate, comment) in [(&for_alice, "alice"), (&for_bob, "bob")] {
        let added = sk_certificate_message(certificate, &key, comment, &[]);
        assert_eq!(&daemon.dispatch(&added, peer(), None)[..], SUCCESS_REPLY);
    }
    let before = listed(&daemon, peer());
    assert_eq!(before[before.len() - 2..], ["alice", "bob"]);
    let mut remove = vec![REMOVE_IDENTITY];
    remove.put_string(&for_alice);
    assert_eq!(&daemon.dispatch(&remove, peer(), None)[..], SUCCESS_REPLY);
    let mut after = before;
    after.retain(|comment| comment != "alice");
    assert_eq!(listed(&daemon, peer()), after);
}

#[test]
fn a_reload_keeps_the_destinations_of_an_added_key() {
    use crate::agent::destination::testing::{destination, hop, host, origin};
    let a = host(1);
    let list: Arc<[crate::agent::destination::Destination]> = Arc::from(
        crate::agent::destination::parse(&destination(
            &origin(),
            &hop("", "a.example", &[(&a.blob, false)]),
        ))
        .unwrap(),
    );
    let stored = || LoadedKey {
        source: KeySource::Declared,
        ..sk_key(TEST_APPLICATION)
    };
    let mut store = KeyStore::default();
    store.push(stored()).unwrap();
    store
        .add(LoadedKey {
            source: KeySource::Runtime,
            constraints: KeyConstraints {
                destinations: Some(Arc::clone(&list)),
                ..KeyConstraints::default()
            },
            ..sk_key(TEST_APPLICATION)
        })
        .unwrap();
    let mut loaded = KeyStore::default();
    loaded.push(stored()).unwrap();
    store.reload(loaded).unwrap();
    assert_eq!(store.keys()[0].constraints.destinations, Some(list));
}

fn user_certificate_of(key: &PublicKey, comment: &str) -> (PublicKey, String) {
    use crate::agent::destination::testing::{CertificateFields, certificate_for, host};
    let user_fields = CertificateFields {
        host: false,
        ..CertificateFields::default()
    };
    let certificate = PublicKey::from_blob(&certificate_for(key, &host(9), &user_fields)).unwrap();
    let line = certificate.to_openssh_line(comment);
    (certificate, line)
}

fn listed_blobs(daemon: &Daemon) -> Vec<Vec<u8>> {
    let answer = daemon.dispatch(&[REQUEST_IDENTITIES], own_peer(), None);
    let mut reader = Reader::new(&answer[4..]);
    assert_eq!(reader.u8(), Ok(IDENTITIES_ANSWER));
    let count = reader.u32().unwrap();
    (0..count)
        .map(|_| {
            let blob = reader.string().unwrap().to_vec();
            reader.str().unwrap();
            blob
        })
        .collect()
}

#[test]
fn certificates_of_state_keys_are_added_listed_and_removed() {
    use crate::agent::destination::testing::{CertificateFields, certificate_for, host};
    let directory = Directory::new();
    let enrolling = enrolling_daemon(&directory, false);
    let key = PublicKey::MlDsa44Ed25519(enrolling.original.public_key().clone());
    let (certificate, line) = user_certificate_of(&key, "certified");
    let certify = |text: &str| {
        key_call(
            &enrolling,
            manage::CERTIFY_EXTENSION,
            &manage::encode_text(text),
        )
    };

    let other = key_file(&SaltSecret::from_bytes(&SALT), 2, "other");
    let (_, other_line) = user_certificate_of(
        &PublicKey::MlDsa44Ed25519(other.public_key().clone()),
        "other",
    );
    assert!(certify(&other_line).is_err());
    let host_certificate = PublicKey::from_blob(&certificate_for(
        &key,
        &host(9),
        &CertificateFields::default(),
    ));
    assert!(host_certificate.is_err());
    assert!(certify(&key.to_openssh_line("plain")).is_err());
    assert!(certify("not a key").is_err());

    certify(&line).unwrap();
    let certificate_file = keys::certificate_path(&enrolling.path);
    assert_eq!(
        fs::read_to_string(&certificate_file).unwrap(),
        format!("{line}\n")
    );
    let blobs = listed_blobs(&enrolling.daemon);
    assert!(blobs.contains(&key.to_blob()));
    assert!(blobs.contains(&certificate.to_blob()));

    let fingerprint = manage::encode_fingerprint(&enrolling.fingerprint);
    key_call(&enrolling, manage::UNCERTIFY_EXTENSION, &fingerprint).unwrap();
    assert!(!certificate_file.exists());
    assert!(!listed_blobs(&enrolling.daemon).contains(&certificate.to_blob()));
    assert!(key_call(&enrolling, manage::UNCERTIFY_EXTENSION, &fingerprint).is_err());

    certify(&line).unwrap();
    key_call(&enrolling, DELETE_EXTENSION, &fingerprint).unwrap();
    assert!(!certificate_file.exists());
    assert_eq!(listed_blobs(&enrolling.daemon), Vec::<Vec<u8>>::new());
}

#[test]
fn uncertify_keeps_the_certificates_of_declared_keys() {
    let directory = Directory::new();
    let enrolling = enrolling_daemon(&directory, true);
    let key = PublicKey::MlDsa44Ed25519(enrolling.original.public_key().clone());
    let (_, line) = user_certificate_of(&key, "declared");
    let certificate_file = directory.subdirectory("credentials").join("key-0-cert.pub");
    fs::write(&certificate_file, &line).unwrap();
    let fingerprint = manage::encode_fingerprint(&enrolling.fingerprint);
    assert!(key_call(&enrolling, manage::UNCERTIFY_EXTENSION, &fingerprint).is_err());
    assert!(certificate_file.exists());
}

#[test]
fn declared_keys_take_certificates_from_the_credentials() {
    let directory = Directory::new();
    let enrolling = enrolling_daemon(&directory, true);
    let key = PublicKey::MlDsa44Ed25519(enrolling.original.public_key().clone());
    let (certificate, line) = user_certificate_of(&key, "declared");
    assert!(
        key_call(
            &enrolling,
            manage::CERTIFY_EXTENSION,
            &manage::encode_text(&line)
        )
        .is_err()
    );
    let credentials = directory.subdirectory("credentials");
    let state = directory.subdirectory("state");
    let salt_secret = SaltSecret::from_bytes(&SALT);
    let certificate_file = credentials.join("key-0-cert.pub");
    fs::write(&certificate_file, &line).unwrap();
    let (store, problems) = keys::load_with(Some(&credentials), &state, Some(&salt_secret.id()));
    assert!(problems.is_empty(), "{problems:?}");
    assert_eq!(store.keys().len(), 2);
    assert_eq!(store.keys()[0].public_key, key);
    assert_eq!(store.keys()[1].public_key, certificate);
    assert_eq!(store.keys()[1].comment, store.keys()[0].comment);
    assert!(matches!(
        store.keys()[1].stored,
        StoredKey::MlDsa44Ed25519(_)
    ));

    let other = key_file(&SaltSecret::from_bytes(&SALT), 2, "other");
    let (_, other_line) = user_certificate_of(
        &PublicKey::MlDsa44Ed25519(other.public_key().clone()),
        "other",
    );
    fs::write(&certificate_file, &other_line).unwrap();
    let (store, problems) = keys::load_with(Some(&credentials), &state, Some(&salt_secret.id()));
    assert_eq!(store.keys().len(), 1);
    assert_eq!(
        problems,
        [format!(
            "Ignored {}: the file isn't a user certificate of the key.",
            certificate_file.display()
        )]
    );
}

#[test]
fn certify_and_uncertify_check_the_key_file() {
    let directory = Directory::new();
    let enrolling = enrolling_daemon(&directory, false);
    let key = PublicKey::MlDsa44Ed25519(enrolling.original.public_key().clone());
    let (_, line) = user_certificate_of(&key, "certified");
    let certificate_file = keys::certificate_path(&enrolling.path);
    let change_key_file = || {
        write_key(
            enrolling.path.parent().unwrap(),
            enrolling.path.file_name().unwrap().to_str().unwrap(),
            &key_file(&SaltSecret::from_bytes(&SALT), 1, "enrolled"),
        );
    };
    let certify = || {
        key_call(
            &enrolling,
            manage::CERTIFY_EXTENSION,
            &manage::encode_text(&line),
        )
    };
    let fingerprint = manage::encode_fingerprint(&enrolling.fingerprint);

    change_key_file();
    let refused = certify().unwrap_err();
    assert!(refused.contains("changed"), "{refused}");
    assert!(!certificate_file.exists());

    certify().unwrap();
    change_key_file();
    let refused = key_call(&enrolling, manage::UNCERTIFY_EXTENSION, &fingerprint).unwrap_err();
    assert!(refused.contains("changed"), "{refused}");
    assert!(certificate_file.exists());
}

#[test]
fn a_declared_salt_secret_can_be_the_export_text() {
    let directory = Directory::new();
    let state = directory.subdirectory("state");
    let credentials = directory.subdirectory("credentials");
    let text = salt::to_text(&SaltSecret::from_bytes(&SALT));
    for written in [format!("{}\n", text.as_str()), text.as_str().to_owned()] {
        fs::write(credentials.join(SALT_SECRET_NAME), written).unwrap();
        let (declared, source) = salt::load(Some(&credentials), &state, true).unwrap();
        assert_eq!(source, SaltSource::Declared);
        assert_eq!(declared.as_bytes(), &SALT);
    }
    for bad in [
        "not base64\n".to_owned(),
        "A".repeat(200),
        format!("{}AAAA\n", text.as_str()),
    ] {
        fs::write(credentials.join(SALT_SECRET_NAME), &bad).unwrap();
        let error = salt::load(Some(&credentials), &state, true).unwrap_err();
        assert!(error.to_string().contains("salt-secret export"), "{error}");
    }
    fs::write(state.join(SALT_SECRET_NAME), format!("{}\n", text.as_str())).unwrap();
    fs::remove_file(credentials.join(SALT_SECRET_NAME)).unwrap();
    assert!(salt::load(Some(&credentials), &state, true).is_err());
}

const MLDSA87_P384_PLAINTEXT_KEY: &str =
    include_str!("../../tests/data/openssh/sshkey-mldsa87_p384_1");

fn read_mldsa87_p384_key_file(path: &Path) -> Mldsa87P384KeyFile {
    Mldsa87P384KeyFile::from_armored(&fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn mldsa87_p384_keys_are_imported_enrolled_exported_and_deleted() {
    let directory = Directory::new();
    let (daemon, signer) = creating_daemon(&directory, Some(SaltSecret::from_bytes(&SALT)), false);
    let expected = openssh_key::parse(MLDSA87_P384_PLAINTEXT_KEY).unwrap();
    let PrivateKey::MlDsa87P384(expected_secret) = &expected.private_key else {
        panic!("the test key is not an ssh-mldsa87-p384 key");
    };
    let made = manage::decode_made(
        &management_call(
            &daemon,
            own_peer(),
            IMPORT_EXTENSION,
            &import_request("", MLDSA87_P384_PLAINTEXT_KEY),
        )
        .unwrap(),
    )
    .unwrap();
    let (public_key, comment) = PublicKey::from_openssh_line(&made.line).unwrap();
    assert_eq!(public_key.to_blob(), expected.public_key.to_blob());
    assert_eq!(comment, expected.comment);
    assert!(
        made.notes.iter().any(|note| note.contains("Test Key")),
        "{:?}",
        made.notes
    );
    let fingerprint = public_key.fingerprint().to_string();
    let path = directory
        .path("state/keys")
        .join(keys::key_file_name(&public_key.fingerprint()));
    let secret = read_mldsa87_p384_key_file(&path)
        .decrypt(0, &HmacSecretOutput::from_bytes(&DEVICE_OUTPUT))
        .unwrap();
    assert_eq!(secret.as_bytes(), expected_secret.as_bytes());
    let again = management_call(
        &daemon,
        own_peer(),
        IMPORT_EXTENSION,
        &import_request("other", MLDSA87_P384_PLAINTEXT_KEY),
    )
    .unwrap_err();
    assert!(again.contains("already"), "{again}");
    assert_eq!(status_of(&daemon).keys, 1);
    management_call(
        &daemon,
        own_peer(),
        ENROLL_EXTENSION,
        &enroll_request(&fingerprint),
    )
    .unwrap();
    let enrolled = read_mldsa87_p384_key_file(&path);
    assert_eq!(enrolled.wraps().len(), 2);
    enrolled
        .decrypt(1, &HmacSecretOutput::from_bytes(&SECOND_DEVICE_OUTPUT))
        .unwrap();
    let list =
        manage::decode_list(&management_call(&daemon, own_peer(), LIST_EXTENSION, &[]).unwrap())
            .unwrap();
    assert_eq!(list.keys.len(), 1);
    assert_eq!(list.keys[0].labels, ["Test Key", SECOND_DEVICE]);
    management_call(
        &daemon,
        own_peer(),
        UNENROLL_EXTENSION,
        &unenroll_request(&fingerprint, SECOND_DEVICE),
    )
    .unwrap();
    assert_eq!(signer.proved.lock().unwrap()[0], 1);
    assert_eq!(read_mldsa87_p384_key_file(&path).wraps().len(), 1);
    let exported = manage::decode_text(
        &management_call(
            &daemon,
            own_peer(),
            EXPORT_EXTENSION,
            &manage::encode_fingerprint(&fingerprint),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(exported, fs::read_to_string(&path).unwrap());
    certify_and_delete(&daemon, &signer, &public_key, &path);
    assert_eq!(signer.created.load(Ordering::SeqCst), 1);
}

fn certify_and_delete(
    daemon: &Daemon,
    signer: &CreatingSigner,
    public_key: &PublicKey,
    path: &Path,
) {
    let fingerprint = public_key.fingerprint().to_string();
    let (certificate, line) = user_certificate_of(public_key, "certified");
    let certify = || {
        management_call(
            daemon,
            own_peer(),
            manage::CERTIFY_EXTENSION,
            &manage::encode_text(&line),
        )
    };
    certify().unwrap();
    let certificate_file = keys::certificate_path(path);
    assert_eq!(
        fs::read_to_string(&certificate_file).unwrap(),
        format!("{line}\n")
    );
    assert!(listed_blobs(daemon).contains(&certificate.to_blob()));
    management_call(
        daemon,
        own_peer(),
        manage::UNCERTIFY_EXTENSION,
        &manage::encode_fingerprint(&fingerprint),
    )
    .unwrap();
    assert!(certificate_file.symlink_metadata().is_err());
    assert!(!listed_blobs(daemon).contains(&certificate.to_blob()));
    certify().unwrap();
    management_call(
        daemon,
        own_peer(),
        DELETE_EXTENSION,
        &manage::encode_fingerprint(&fingerprint),
    )
    .unwrap();
    assert!(path.symlink_metadata().is_err());
    assert!(certificate_file.symlink_metadata().is_err());
    assert_eq!(*signer.proved.lock().unwrap(), [1, 1, 1]);
    assert_eq!(status_of(daemon).keys, 0);
}

#[test]
fn keygen_makes_mldsa87_p384_keys_when_asked() {
    let directory = Directory::new();
    let (daemon, signer) = creating_daemon(&directory, Some(SaltSecret::from_bytes(&SALT)), false);
    let made = manage::decode_made(
        &management_call(
            &daemon,
            own_peer(),
            manage::KEYGEN_EXTENSION,
            &keygen_request_for(NEW_KEY_COMMENT, KeyAlgorithm::MlDsa87P384),
        )
        .unwrap(),
    )
    .unwrap();
    let (public_key, comment) = PublicKey::from_openssh_line(&made.line).unwrap();
    assert_eq!(
        public_key.algorithm(),
        crate::composite::mldsa87_p384::ALGORITHM
    );
    assert_eq!(comment, NEW_KEY_COMMENT);
    let path = directory
        .path("state/keys")
        .join(keys::key_file_name(&public_key.fingerprint()));
    let file = read_mldsa87_p384_key_file(&path);
    assert_eq!(file.ssh_public_key(), public_key);
    let secret = file
        .decrypt(0, &HmacSecretOutput::from_bytes(&DEVICE_OUTPUT))
        .unwrap();
    assert_eq!(secret.public_key(), *file.public_key());
    assert_eq!(status_of(&daemon).keys, 1);
    assert_eq!(signer.created.load(Ordering::SeqCst), 1);
    management_call(&daemon, own_peer(), manage::KEYGEN_EXTENSION, b"broken").unwrap_err();
}

#[test]
fn mldsa87_p384_keygen_needs_a_salt_secret_a_valid_comment_and_a_permitted_user() {
    let directory = Directory::new();
    let (daemon, signer) = creating_daemon(&directory, None, false);
    let refusal = management_call(
        &daemon,
        own_peer(),
        manage::KEYGEN_EXTENSION,
        &keygen_request_for(NEW_KEY_COMMENT, KeyAlgorithm::MlDsa87P384),
    )
    .unwrap_err();
    assert_eq!(refusal, keys::MISSING_SALT_SECRET);
    let other = Directory::new();
    let (daemon, _) = creating_daemon(&other, Some(SaltSecret::from_bytes(&SALT)), false);
    let refusal = management_call(
        &daemon,
        own_peer(),
        manage::KEYGEN_EXTENSION,
        &keygen_request_for("bad\ncomment", KeyAlgorithm::MlDsa87P384),
    )
    .unwrap_err();
    assert!(refusal.contains("comment"), "{refusal}");
    let stranger = Peer {
        uid: current_uid() + 1,
        ..own_peer()
    };
    assert_eq!(
        management_call(
            &daemon,
            stranger,
            manage::KEYGEN_EXTENSION,
            &keygen_request_for(NEW_KEY_COMMENT, KeyAlgorithm::MlDsa87P384)
        ),
        Err("failure".into())
    );
    assert_eq!(signer.created.load(Ordering::SeqCst), 0);
}
