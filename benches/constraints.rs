#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::fs;
use std::hint::black_box;
use std::path::PathBuf;

use agent_crabs::daemon::configured::{CONSTRAINTS_NAME, Configured};
use agent_crabs::daemon::destination;
use agent_crabs::daemon::keys::{KeySource, KeyStore, LoadedKey, SkKey, StoredKey};
use agent_crabs::daemon::peer::Peer;
use agent_crabs::daemon::server::{Daemon, UnavailableSigner};
use agent_crabs::daemon::session::Session;
use agent_crabs::key::{ED25519_ALGORITHM, ED25519_PUBLIC_KEY_LENGTH, PublicKey, signature_blob};
use agent_crabs::pattern;
use agent_crabs::prompt::BrokerRegistry;
use agent_crabs::wire::Writer as _;
use base64ct::{Base64, Encoding as _};
use criterion::{Criterion, criterion_group, criterion_main};
use ed25519_dalek::Signer as _;

const KEYS: u8 = 16;
const KNOWN_HOSTS: usize = 4096;
const DESTINATIONS_PER_KEY: usize = 4;
const BOUND_HOST: usize = 3;
const REQUEST_IDENTITIES: u8 = 11;
const SESSION_ID: [u8; 32] = [7; 32];
const HOST_LIST: &str = "*.other.example,host-*.example,!bad.example";

fn host_signing_key(index: usize) -> ed25519_dalek::SigningKey {
    let mut seed = [0; 32];
    seed[..size_of::<u64>()].copy_from_slice(&u64::try_from(index).unwrap().to_be_bytes());
    ed25519_dalek::SigningKey::from_bytes(&seed)
}

fn host_blob(key: &ed25519_dalek::SigningKey) -> Vec<u8> {
    let mut blob = Vec::new();
    blob.put_str(ED25519_ALGORITHM);
    blob.put_string(key.verifying_key().as_bytes());
    blob
}

fn user_key(index: u8) -> (PublicKey, SkKey) {
    let application = format!("ssh:bench-{index}");
    (
        PublicKey::SkEd25519 {
            key: [index; ED25519_PUBLIC_KEY_LENGTH],
            application: application.clone().into(),
        },
        SkKey {
            application: application.into(),
            flags: 1,
            key_handle: vec![index; 64].into(),
        },
    )
}

fn credentials() -> PathBuf {
    let directory =
        std::env::temp_dir().join(format!("agent-crabs-constraints-{}", std::process::id()));
    let _ = fs::remove_dir_all(&directory);
    fs::create_dir(&directory).unwrap();
    let mut known_hosts = String::new();
    for index in 0..KNOWN_HOSTS {
        let blob = host_blob(&host_signing_key(index));
        writeln!(
            known_hosts,
            "host-{index}.example,10.0.{}.{} {ED25519_ALGORITHM} {}",
            index / 256,
            index % 256,
            Base64::encode_string(&blob)
        )
        .unwrap();
    }
    fs::write(directory.join("known-hosts"), known_hosts).unwrap();
    let mut rules = String::new();
    for index in 0..KEYS {
        let fingerprint = user_key(index).0.fingerprint();
        writeln!(rules, "{fingerprint} confirm").unwrap();
        for destination in 0..DESTINATIONS_PER_KEY {
            writeln!(
                rules,
                "{fingerprint} destination alice@host-{destination}.example"
            )
            .unwrap();
        }
    }
    fs::write(directory.join(CONSTRAINTS_NAME), rules).unwrap();
    directory
}

fn store(configured: &Configured) -> KeyStore {
    let mut keys = KeyStore::default();
    for index in 0..KEYS {
        let (public_key, stored) = user_key(index);
        let constraints = configured
            .constraints_for(&public_key.fingerprint())
            .unwrap();
        keys.push(LoadedKey {
            stored: StoredKey::Sk(stored),
            public_key,
            comment: format!("bench key {index}"),
            source: KeySource::State,
            path: PathBuf::new(),
            constraints,
        })
        .unwrap();
    }
    keys
}

fn bound_session() -> Session {
    let host = host_signing_key(BOUND_HOST);
    let mut contents = Vec::new();
    contents.put_string(&host_blob(&host));
    contents.put_string(&SESSION_ID);
    contents.put_string(&signature_blob(
        ED25519_ALGORITHM,
        &host.sign(&SESSION_ID).to_bytes(),
    ));
    contents.put_u8(0);
    let mut session = Session::default();
    session.bind(&contents).unwrap();
    session
}

fn peer() -> Peer {
    Peer {
        pid: std::process::id(),
        uid: rustix::process::getuid().as_raw(),
        gid: 0,
    }
}

fn benches(criterion: &mut Criterion) {
    let directory = credentials();
    let mut problems = Vec::new();
    let configured = Configured::load(Some(&directory), &mut problems);
    assert_eq!(problems, Vec::<String>::new());
    let keys = store(&configured);
    let destinations = keys.keys()[0].constraints.destinations.clone().unwrap();
    let daemon = Daemon::new(
        rustix::process::getuid().as_raw(),
        keys,
        BrokerRegistry::new(),
        Box::new(UnavailableSigner),
    );
    let mut session = bound_session();
    let peer = peer();
    let now = destination::now();

    criterion.bench_function(
        &format!("constraints/load_{KNOWN_HOSTS}_known_hosts"),
        |bencher| {
            bencher.iter(|| {
                let mut problems = Vec::new();
                black_box(Configured::load(Some(black_box(&directory)), &mut problems))
            });
        },
    );
    criterion.bench_function(
        &format!("constraints/identities_of_{KEYS}_keys"),
        |bencher| {
            bencher.iter(|| {
                black_box(daemon.dispatch_on(
                    black_box(&[REQUEST_IDENTITIES]),
                    peer,
                    None,
                    &mut session,
                ))
            });
        },
    );
    let session = bound_session();
    criterion.bench_function("constraints/identity_permitted", |bencher| {
        bencher.iter(|| {
            black_box(destination::identity_permitted(
                black_box(&destinations),
                &session,
                Some("alice"),
                now,
            ))
        });
    });
    criterion.bench_function("constraints/host_list", |bencher| {
        bencher.iter(|| {
            black_box(pattern::host_list_matches(
                black_box("host-3.example"),
                black_box(HOST_LIST),
            ))
        });
    });
    let _ = fs::remove_dir_all(&directory);
}

criterion_group!(constraints, benches);
criterion_main!(constraints);
