#![forbid(unsafe_code)]

use std::fs;
use std::hint::black_box;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use agent_crabs::agent::message::EXTENSION;
use agent_crabs::composite::CompositeSeed;

use agent_crabs::daemon::keys::{self, KeyStore};
use agent_crabs::daemon::manage::Management;
use agent_crabs::daemon::peer::Peer;
use agent_crabs::daemon::salt::SaltCell;
use agent_crabs::daemon::server::{Daemon, UnavailableSigner};
use agent_crabs::key::PublicKey;
use agent_crabs::keyfile::{
    Credential, HmacSecretOutput, KeyFile, NewKeyFile, RP_ID, SECRET_LENGTH, SaltSecret, WrapFlags,
};
use agent_crabs::manage::{
    EXPORT_EXTENSION, LIST_EXTENSION, STATUS_EXTENSION, SaltOrigin, encode_fingerprint,
};
use agent_crabs::prompt::BrokerRegistry;
use agent_crabs::wire::Writer as _;
use criterion::{Criterion, criterion_group, criterion_main};

const KEYS: usize = 32;
const WRAPS: usize = 2;
const SALT: [u8; SECRET_LENGTH] = [0x11; SECRET_LENGTH];
const KIB: usize = 1024;
const STORES_FOR_MEMORY: usize = 16;

fn output(wrap: usize) -> HmacSecretOutput {
    HmacSecretOutput::from_bytes(&[u8::try_from(wrap + 1).unwrap(); SECRET_LENGTH])
}

fn key_file(salt_secret: &SaltSecret, number: usize) -> KeyFile {
    let new = NewKeyFile::new(salt_secret).unwrap();
    let wraps = (0..WRAPS)
        .map(|wrap| {
            let credential = Credential {
                rp_id: RP_ID.into(),
                credential_id: vec![u8::try_from(wrap + 1).unwrap(); 64].into(),
                flags: WrapFlags::new(false, false),
                aaguid: [1; 16],
                label: format!("YubiKey 5 NFC {wrap}").into(),
            };
            (
                credential,
                new.prepare_wrap(salt_secret).unwrap(),
                output(wrap),
            )
        })
        .collect();
    let seed = CompositeSeed::from_bytes(&[u8::try_from(number).unwrap(); 64]);
    new.finish(&seed, &format!("user{number}@example.org"), wraps)
        .unwrap()
}

struct State(PathBuf);

impl Drop for State {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn state(salt_secret: &SaltSecret) -> (State, Vec<String>) {
    let root =
        std::env::temp_dir().join(format!("agent-crabs-manage-bench-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let directory = root.join("keys");
    fs::create_dir_all(&directory).unwrap();
    let fingerprints = (0..KEYS)
        .map(|number| {
            let file = key_file(salt_secret, number);
            let public_key = PublicKey::MlDsa44Ed25519(file.public_key().clone());
            let fingerprint = public_key.fingerprint();
            fs::write(
                directory.join(keys::key_file_name(&fingerprint)),
                file.to_armored(),
            )
            .unwrap();
            fingerprint.to_string()
        })
        .collect();
    (State(root), fingerprints)
}

fn message(name: &str, contents: &[u8]) -> Vec<u8> {
    let mut message = vec![EXTENSION];
    message.put_str(name);
    message.extend_from_slice(contents);
    message
}

fn load(state: &Path, salt_secret: &SaltSecret) -> KeyStore {
    let (store, problems) = keys::load_with(None, state, Some(&salt_secret.id()));
    assert_eq!(problems, Vec::<String>::new());
    store
}

fn resident() -> usize {
    fs::read_to_string("/proc/self/status")
        .unwrap()
        .lines()
        .find(|line| line.starts_with("VmRSS:"))
        .and_then(|line| line.split_ascii_whitespace().nth(1))
        .and_then(|kib| kib.parse::<usize>().ok())
        .unwrap()
        * KIB
}

fn report_memory(state: &Path, salt_secret: &SaltSecret) {
    let before = resident();
    let stores: Vec<KeyStore> = (0..STORES_FOR_MEMORY)
        .map(|_| load(state, salt_secret))
        .collect();
    let after = resident();
    println!(
        "{KEYS} keys with {WRAPS} security keys: {} bytes of resident memory per key",
        after.saturating_sub(before) / (STORES_FOR_MEMORY * KEYS)
    );
    drop(black_box(stores));
}

fn management(criterion: &mut Criterion) {
    let salt_secret = SaltSecret::from_bytes(&SALT);
    let (state, fingerprints) = state(&salt_secret);
    report_memory(&state.0, &salt_secret);
    let uid = rustix::process::getuid().as_raw();
    let daemon = Daemon::new(
        uid,
        load(&state.0, &salt_secret),
        BrokerRegistry::new(),
        Box::new(UnavailableSigner),
    );
    assert!(daemon.set_management(Management::new(
        state.0.clone(),
        None,
        Arc::new(SaltCell::new(Some(SaltSecret::from_bytes(&SALT)))),
        SaltOrigin::Stored,
        Vec::new(),
    )));
    let peer = Peer {
        pid: std::process::id(),
        uid,
        gid: rustix::process::getgid().as_raw(),
    };
    let list = message(LIST_EXTENSION, &[]);
    let status = message(STATUS_EXTENSION, &[]);
    let export = message(
        EXPORT_EXTENSION,
        &encode_fingerprint(&fingerprints[KEYS / 2]),
    );
    criterion.bench_function(&format!("list of {KEYS} keys"), |bencher| {
        bencher.iter(|| black_box(daemon.dispatch(black_box(&list), peer, None)));
    });
    criterion.bench_function(&format!("status of {KEYS} keys"), |bencher| {
        bencher.iter(|| black_box(daemon.dispatch(black_box(&status), peer, None)));
    });
    criterion.bench_function("export of one key", |bencher| {
        bencher.iter(|| black_box(daemon.dispatch(black_box(&export), peer, None)));
    });
    criterion.bench_function(&format!("load of {KEYS} key files"), |bencher| {
        bencher.iter(|| black_box(load(&state.0, &salt_secret)));
    });
    criterion.bench_function("new key file with 2 checked wraps", |bencher| {
        bencher.iter(|| {
            let file = key_file(&salt_secret, 7);
            for wrap in 0..WRAPS {
                file.check_wrap(wrap, &output(wrap)).unwrap();
            }
            file
        });
    });
}

criterion_group! {
    name = benches;
    config = Criterion::default().sample_size(30);
    targets = management
}
criterion_main!(benches);
