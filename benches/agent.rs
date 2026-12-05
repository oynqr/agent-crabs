#![forbid(unsafe_code)]

use std::hint::black_box;
use std::io::{Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use agent_crabs::agent::{Request, SignPurpose};
use agent_crabs::daemon::activation;
use agent_crabs::daemon::keys::{KeyConstraints, KeySource, KeyStore, LoadedKey, SkKey, StoredKey};
use agent_crabs::daemon::peer::Peer;
use agent_crabs::daemon::server::{Daemon, UnavailableSigner};
use agent_crabs::key::{ED25519_PUBLIC_KEY_LENGTH, PublicKey};
use agent_crabs::prompt::BrokerRegistry;
use agent_crabs::wire::Writer as _;
use criterion::{Criterion, criterion_group, criterion_main};

const KEY_COUNT: u8 = 16;
const REQUEST_IDENTITIES: u8 = 11;
const SIGN_REQUEST: u8 = 13;
const USERAUTH_REQUEST: u8 = 50;
const SESSION_ID: [u8; 32] = [7; 32];
const LENGTH_PREFIX_LENGTH: usize = 4;
const START_TIMEOUT: Duration = Duration::from_secs(5);

fn key(index: u8) -> LoadedKey {
    let application = format!("ssh:bench-{index}");
    LoadedKey {
        stored: StoredKey::Sk(SkKey {
            application: application.clone().into(),
            flags: 1,
            key_handle: vec![index; 64].into(),
        }),
        public_key: PublicKey::SkEd25519 {
            key: [index; ED25519_PUBLIC_KEY_LENGTH],
            application: application.into(),
        },
        comment: format!("bench key {index}"),
        source: KeySource::State,
        path: PathBuf::new(),
        constraints: KeyConstraints::default(),
    }
}

fn daemon() -> Arc<Daemon> {
    let mut keys = KeyStore::default();
    for index in 0..KEY_COUNT {
        keys.push(key(index)).unwrap();
    }
    Daemon::new(
        rustix::process::getuid().as_raw(),
        keys,
        BrokerRegistry::new(),
        Box::new(UnavailableSigner),
    )
}

fn user_authentication(public_key: &PublicKey) -> Vec<u8> {
    let mut data = Vec::new();
    data.put_string(&SESSION_ID);
    data.put_u8(USERAUTH_REQUEST);
    data.put_str("alice");
    data.put_str("ssh-connection");
    data.put_str("publickey");
    data.put_u8(1);
    data.put_str(public_key.algorithm());
    data.put_string(&public_key.to_blob());
    data
}

fn sign_message(key_blob: &[u8], data: &[u8]) -> Vec<u8> {
    let mut message = vec![SIGN_REQUEST];
    message.put_string(key_blob);
    message.put_string(data);
    message.put_u32(0);
    message
}

fn peer() -> Peer {
    Peer {
        pid: std::process::id(),
        uid: rustix::process::getuid().as_raw(),
        gid: 0,
    }
}

fn framed(message: &[u8]) -> Vec<u8> {
    let mut frame = u32::try_from(message.len()).unwrap().to_be_bytes().to_vec();
    frame.extend_from_slice(message);
    frame
}

fn read_reply(stream: &mut UnixStream, buffer: &mut Vec<u8>) {
    let mut prefix = [0; LENGTH_PREFIX_LENGTH];
    stream.read_exact(&mut prefix).unwrap();
    buffer.resize(usize::try_from(u32::from_be_bytes(prefix)).unwrap(), 0);
    stream.read_exact(buffer).unwrap();
}

fn listening_daemon() -> (PathBuf, PathBuf) {
    let directory = std::env::temp_dir().join(format!("agent-crabs-bench-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir(&directory).unwrap();
    let agent = directory.join("agent.sock");
    let listeners = activation::bind(&agent, &directory.join("prompt.sock")).unwrap();
    let daemon = daemon();
    thread::spawn(move || daemon.run(listeners));
    let deadline = Instant::now() + START_TIMEOUT;
    while UnixStream::connect(&agent).is_err() {
        assert!(Instant::now() < deadline);
        thread::yield_now();
    }
    (directory, agent)
}

fn benches(criterion: &mut Criterion) {
    let daemon = daemon();
    let first = key(0).public_key;
    let blob = first.to_blob();
    let data = user_authentication(&first);
    let identities = [REQUEST_IDENTITIES];
    let unknown = sign_message(&[1, 2, 3], &data);
    let peer = peer();

    criterion.bench_function("agent/parse_sign_request", |bencher| {
        let message = sign_message(&blob, &data);
        bencher.iter(|| Request::parse(black_box(&message)).is_ok());
    });
    criterion.bench_function("agent/purpose_user_authentication", |bencher| {
        bencher.iter(|| SignPurpose::parse(black_box(&data), black_box(&blob)).is_websafe());
    });
    criterion.bench_function("agent/dispatch_identities", |bencher| {
        bencher.iter(|| daemon.dispatch(black_box(&identities), peer, None).len());
    });
    criterion.bench_function("agent/dispatch_unknown_key", |bencher| {
        bencher.iter(|| daemon.dispatch(black_box(&unknown), peer, None).len());
    });

    let (directory, agent) = listening_daemon();
    let mut stream = UnixStream::connect(&agent).unwrap();
    let request = framed(&identities);
    let mut reply = Vec::new();
    criterion.bench_function("agent/round_trip_identities", |bencher| {
        bencher.iter(|| {
            stream.write_all(&request).unwrap();
            read_reply(&mut stream, &mut reply);
            reply.len()
        });
    });
    criterion.bench_function("agent/connect_and_list", |bencher| {
        bencher.iter(|| {
            let mut connection = UnixStream::connect(&agent).unwrap();
            connection.write_all(&request).unwrap();
            read_reply(&mut connection, &mut reply);
            reply.len()
        });
    });
    let _ = std::fs::remove_dir_all(directory);
}

criterion_group!(agent, benches);
criterion_main!(agent);
