#![forbid(unsafe_code)]

use std::fs;
use std::hint::black_box;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use agent_crabs::agent::SignPurpose;
use agent_crabs::composite::mldsa44_ed25519::Mldsa44Ed25519Seed;
use agent_crabs::composite::mldsa87_p384::{self, Mldsa87P384Secret};
use agent_crabs::daemon::keys::{KeyConstraints, KeySource, LoadedKey, StoredAlgorithm, StoredKey};
use agent_crabs::daemon::session::Session;
use agent_crabs::daemon::ticket::{
    Prepared, ProcTerminals, Refusal, Terminal, TerminalSource, TicketPolicy, TicketPurpose,
    TicketRequest, Tickets,
};
use agent_crabs::keyfile::{
    AlgorithmSecret, CompositeAlgorithm, Credential, HmacSecretOutput, KeyFileOf,
    Mldsa44Ed25519Algorithm, Mldsa87P384Algorithm, NewKeyFile, RP_ID, SECRET_LENGTH, SaltSecret,
    WrapFlags,
};
use agent_crabs::keyring::{SEED_LENGTH, TicketStore};
use agent_crabs::prompt::protocol::Description;
use agent_crabs::sshsig::{HashAlgorithm, SignedData};
use criterion::{Criterion, criterion_group, criterion_main};
use rustix::process::{Pid, PidfdFlags, pidfd_open};

const PROGRAM: &str = "/run/current-system/sw/bin/ssh";
const TTY: u32 = 34_816;
const LEADER_START: u64 = 4_242;
const LIFETIME: Duration = Duration::from_secs(600);
const SEED: [u8; SEED_LENGTH] = [0x66; SEED_LENGTH];
const TICKETS_FOR_MEMORY: usize = 100;
const KIB: usize = 1024;
const HASH: [u8; 64] = [0; 64];
const MLDSA87_P384_SECRET: [u8; mldsa87_p384::SECRET_LENGTH] = [0x66; mldsa87_p384::SECRET_LENGTH];

struct FixedTerminal {
    tty: u32,
}

struct CountingTerminal(AtomicU32);

impl TerminalSource for CountingTerminal {
    fn terminal(&self, _pid: u32, _pidfd: BorrowedFd<'_>) -> Result<Terminal, Refusal> {
        Ok(Terminal {
            tty: self.0.fetch_add(1, Ordering::Relaxed),
            session: i32::try_from(std::process::id()).unwrap(),
            leader_start: LEADER_START,
            leader: own_pidfd(),
        })
    }
}

impl TerminalSource for FixedTerminal {
    fn terminal(&self, _pid: u32, _pidfd: BorrowedFd<'_>) -> Result<Terminal, Refusal> {
        Ok(Terminal {
            tty: self.tty,
            session: i32::try_from(std::process::id()).unwrap(),
            leader_start: LEADER_START,
            leader: own_pidfd(),
        })
    }
}

fn own_pidfd() -> OwnedFd {
    let pid = Pid::from_raw(i32::try_from(std::process::id()).unwrap()).unwrap();
    pidfd_open(pid, PidfdFlags::empty()).unwrap()
}

fn composite_key() -> LoadedKey {
    loaded_key(&Mldsa44Ed25519Seed::from_bytes(&SEED), |file| {
        StoredKey::MlDsa44Ed25519(Box::new(file))
    })
}

fn loaded_key<S: AlgorithmSecret>(
    secret: &S,
    stored: impl FnOnce(KeyFileOf<S::Algorithm>) -> StoredKey,
) -> LoadedKey {
    let salt_secret = SaltSecret::from_bytes(&[0x55; SECRET_LENGTH]);
    let new = NewKeyFile::new(&salt_secret).unwrap();
    let pending = new.prepare_wrap(&salt_secret).unwrap();
    let credential = Credential {
        rp_id: RP_ID.into(),
        credential_id: vec![1; 16].into(),
        flags: WrapFlags::new(false, false),
        aaguid: [0; 16],
        label: "Bench Key".into(),
    };
    let output = HmacSecretOutput::from_bytes(&[7; SECRET_LENGTH]);
    let file = new
        .finish(secret, "bench@tickets", vec![(credential, pending, output)])
        .unwrap();
    LoadedKey {
        public_key: file.ssh_public_key(),
        comment: file.comment().to_owned(),
        stored: stored(file),
        source: KeySource::State,
        path: PathBuf::new(),
        constraints: KeyConstraints::default(),
    }
}

fn description() -> Description {
    Description {
        id: 1,
        exe: Some(PROGRAM.into()),
        display: false,
        tty_ok: true,
    }
}

fn start(store: TicketStore, tty: u32) -> Tickets {
    Tickets::start(
        TicketPolicy {
            lifetime: LIFETIME,
            purposes: TicketPurpose::defaults(),
            programs: vec![PROGRAM.into()],
            allow_forwarded: false,
        },
        store,
        Box::new(FixedTerminal { tty }),
    )
    .unwrap()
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

fn report_memory(key: &LoadedKey, purpose: &SignPurpose<'_>, session: &Session) {
    let pidfd = own_pidfd();
    let tickets = Tickets::start(
        TicketPolicy {
            lifetime: LIFETIME,
            purposes: TicketPurpose::defaults(),
            programs: vec![PROGRAM.into()],
            allow_forwarded: false,
        },
        TicketStore::open().unwrap(),
        Box::new(CountingTerminal(AtomicU32::new(TTY))),
    )
    .unwrap();
    let request = TicketRequest {
        key,
        fingerprint: key.public_key.fingerprint(),
        purpose,
        session,
        pid: std::process::id(),
        pidfd: pidfd.as_fd(),
    };
    let before = resident();
    let started = Instant::now();
    let mut granted = 0;
    for _ in 0..TICKETS_FOR_MEMORY {
        let prepared = tickets.prepare(&request, || Some(description())).unwrap();
        granted += usize::from(tickets.grant_secret(&prepared, &SEED));
    }
    let elapsed = started.elapsed();
    let after = resident();
    eprintln!(
        "{granted} tickets: {} bytes of resident memory and {:?} for prepare and grant per ticket",
        after.saturating_sub(before) / granted.max(1),
        elapsed / u32::try_from(granted.max(1)).unwrap()
    );
}

fn tickets(criterion: &mut Criterion) {
    let store = TicketStore::open().unwrap();
    let key = composite_key();
    let purpose = SignPurpose::Signature(SignedData {
        namespace: "git",
        hash_algorithm: HashAlgorithm::Sha512,
        hash: &HASH,
    });
    let session = Session::default();
    let pidfd = own_pidfd();
    report_memory(&key, &purpose, &session);
    let tickets = start(store, TTY);
    let request = TicketRequest {
        key: &key,
        fingerprint: key.public_key.fingerprint(),
        purpose: &purpose,
        session: &session,
        pid: std::process::id(),
        pidfd: pidfd.as_fd(),
    };
    let prepared = tickets.prepare(&request, || Some(description())).unwrap();
    assert!(tickets.grant_secret(&prepared, &SEED));
    criterion.bench_function("prepare", |bencher| {
        bencher.iter(|| black_box(tickets.prepare(black_box(&request), || Some(description()))));
    });
    let mut seed = Zeroizing::new([0; SEED_LENGTH]);
    criterion.bench_function("take", |bencher| {
        bencher.iter(|| black_box(tickets.take_secret(black_box(&prepared), &mut seed[..])));
    });
    criterion.bench_function("proc terminal", |bencher| {
        bencher.iter(|| {
            black_box(ProcTerminals.terminal(black_box(std::process::id()), pidfd.as_fd()))
        });
    });
}

fn sign_from_ticket<K: StoredAlgorithm>(
    key: &LoadedKey,
    tickets: &Tickets,
    prepared: &Prepared,
    signed_data: &[u8],
) -> Box<[u8]> {
    let file = K::stored_file(&key.stored).unwrap();
    let mut secret = Zeroizing::new(K::empty_secret());
    assert!(tickets.take_secret(prepared, AsMut::<[u8]>::as_mut(&mut *secret)));
    let signing_key = file.signing_key_from_seed(&secret).unwrap();
    drop(secret);
    K::sign(&signing_key, signed_data).unwrap()
}

fn signatures_from_tickets(criterion: &mut Criterion) {
    let tickets = start(TicketStore::open().unwrap(), TTY);
    let signed = SignedData {
        namespace: "git",
        hash_algorithm: HashAlgorithm::Sha512,
        hash: &HASH,
    };
    let signed_data = signed.encode();
    let purpose = SignPurpose::Signature(signed);
    let session = Session::default();
    let pidfd = own_pidfd();
    let mldsa87_secret = Mldsa87P384Secret::from_bytes(&MLDSA87_P384_SECRET).unwrap();
    let keys = [
        composite_key(),
        loaded_key(&mldsa87_secret, |file| {
            StoredKey::MlDsa87P384(Box::new(file))
        }),
    ];
    let prepared: Vec<Prepared> = keys
        .iter()
        .map(|key| {
            let request = TicketRequest {
                key,
                fingerprint: key.public_key.fingerprint(),
                purpose: &purpose,
                session: &session,
                pid: std::process::id(),
                pidfd: pidfd.as_fd(),
            };
            tickets.prepare(&request, || Some(description())).unwrap()
        })
        .collect();
    let mldsa44_secret = Mldsa44Ed25519Seed::from_bytes(&SEED);
    assert!(tickets.grant_secret(&prepared[0], mldsa44_secret.secret_bytes()));
    assert!(tickets.grant_secret(&prepared[1], mldsa87_secret.secret_bytes()));
    let mut secret = Zeroizing::new(Mldsa87P384Algorithm::empty_secret());
    criterion.bench_function("take mldsa87-p384", |bencher| {
        bencher.iter(|| black_box(tickets.take_secret(black_box(&prepared[1]), &mut *secret)));
    });
    assert!(tickets.take_secret(&prepared[1], &mut *secret));
    assert_eq!(&*secret, mldsa87_secret.as_bytes());
    criterion.bench_function("sign from a ticket mldsa44-ed25519", |bencher| {
        bencher.iter(|| {
            black_box(sign_from_ticket::<Mldsa44Ed25519Algorithm>(
                &keys[0],
                &tickets,
                &prepared[0],
                &signed_data,
            ))
        });
    });
    criterion.bench_function("sign from a ticket mldsa87-p384", |bencher| {
        bencher.iter(|| {
            black_box(sign_from_ticket::<Mldsa87P384Algorithm>(
                &keys[1],
                &tickets,
                &prepared[1],
                &signed_data,
            ))
        });
    });
}

criterion_group!(benches, tickets, signatures_from_tickets);
criterion_main!(benches);
