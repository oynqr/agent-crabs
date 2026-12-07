#![forbid(unsafe_code)]

use std::hint::black_box;

use agent_crabs::composite::mldsa44_ed25519::Mldsa44Ed25519Seed;
use agent_crabs::composite::{self};
use agent_crabs::daemon::lock::AgentLock;
use agent_crabs::daemon::session::{MAXIMUM_SESSION_BINDS, Session};
use agent_crabs::key::{ED25519_ALGORITHM, PublicKey, signature_blob};
use agent_crabs::wire::Writer as _;
use criterion::{Criterion, criterion_group, criterion_main};
use ed25519_dalek::Signer as _;
use rsa::pkcs1v15;
use rsa::signature::SignatureEncoding as _;
use rsa::traits::PublicKeyParts as _;
use sha2::Sha512;

const SESSION_ID: [u8; 32] = [7; 32];
const NEGATIVE_SIGN_BIT: u8 = 0x80;
const HOST_CERTIFICATE_TYPE: u32 = 2;
const RSA_SHA512_ALGORITHM: &str = "rsa-sha2-512";
const SESSIONS_FOR_MEMORY: usize = 1024;
const KIB: usize = 1024;
const PASSPHRASE: &[u8] = b"bench passphrase";

type SignFunction = Box<dyn Fn(&[u8]) -> Vec<u8>>;

struct HostKey {
    name: &'static str,
    blob: Vec<u8>,
    sign: SignFunction,
}

fn mpint(bytes: &[u8]) -> Vec<u8> {
    let start = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(bytes.len());
    let mut number = Vec::new();
    if bytes
        .get(start)
        .is_some_and(|first| first & NEGATIVE_SIGN_BIT != 0)
    {
        number.push(0);
    }
    number.extend_from_slice(&bytes[start..]);
    number
}

fn ecdsa_blob(algorithm: &str, r: &[u8], s: &[u8]) -> Vec<u8> {
    let mut inner = Vec::new();
    inner.put_string(&mpint(r));
    inner.put_string(&mpint(s));
    signature_blob(algorithm, &inner)
}

fn curve_blob(algorithm: &str, curve: &str, point: &[u8]) -> Vec<u8> {
    let mut blob = Vec::new();
    blob.put_str(algorithm);
    blob.put_str(curve);
    blob.put_string(point);
    blob
}

fn ed25519(seed: u8) -> HostKey {
    let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
    HostKey {
        name: "ed25519",
        blob: PublicKey::Ed25519(key.verifying_key().to_bytes()).to_blob(),
        sign: Box::new(move |data| signature_blob(ED25519_ALGORITHM, &key.sign(data).to_bytes())),
    }
}

fn composite() -> HostKey {
    let seed = Mldsa44Ed25519Seed::from_bytes(&[5; 64]);
    HostKey {
        name: "mldsa44-ed25519",
        blob: PublicKey::MlDsa44Ed25519(seed.public_key()).to_blob(),
        sign: Box::new(move |data| {
            signature_blob(
                composite::mldsa44_ed25519::ALGORITHM,
                &seed.signing_key().sign(data).unwrap()[..],
            )
        }),
    }
}

fn p256() -> HostKey {
    let algorithm = "ecdsa-sha2-nistp256";
    let key = p256::ecdsa::SigningKey::from_slice(&[3; 32]).unwrap();
    HostKey {
        name: "p256",
        blob: curve_blob(algorithm, "nistp256", &key.verifying_key().to_sec1_bytes()),
        sign: Box::new(move |data| {
            let signature: p256::ecdsa::Signature = key.sign(data);
            let (r, s) = signature.split_bytes();
            ecdsa_blob(algorithm, &r, &s)
        }),
    }
}

fn p384() -> HostKey {
    let algorithm = "ecdsa-sha2-nistp384";
    let key = p384::ecdsa::SigningKey::from_slice(&[3; 48]).unwrap();
    HostKey {
        name: "p384",
        blob: curve_blob(algorithm, "nistp384", &key.verifying_key().to_sec1_bytes()),
        sign: Box::new(move |data| {
            let signature: p384::ecdsa::Signature = key.sign(data);
            let (r, s) = signature.split_bytes();
            ecdsa_blob(algorithm, &r, &s)
        }),
    }
}

fn p521() -> HostKey {
    let algorithm = "ecdsa-sha2-nistp521";
    let mut secret = [3; 66];
    secret[0] = 1;
    let key = p521::ecdsa::SigningKey::from_slice(&secret).unwrap();
    HostKey {
        name: "p521",
        blob: curve_blob(
            algorithm,
            "nistp521",
            &p521::ecdsa::VerifyingKey::from(&key).to_sec1_bytes(),
        ),
        sign: Box::new(move |data| {
            let signature: p521::ecdsa::Signature = key.sign(data);
            let (r, s) = signature.split_bytes();
            ecdsa_blob(algorithm, &r, &s)
        }),
    }
}

fn rsa(name: &'static str, bits: usize) -> HostKey {
    let private = rsa::PrivateKey::new(&mut getrandom::SysRng, bits).unwrap();
    let public = private.to_public_key();
    let mut blob = Vec::new();
    blob.put_str("ssh-rsa");
    blob.put_string(&mpint(&public.e().to_be_bytes()));
    blob.put_string(&mpint(&public.n().to_be_bytes()));
    let signer = pkcs1v15::SigningKey::<Sha512>::new(private);
    HostKey {
        name,
        blob,
        sign: Box::new(move |data| {
            signature_blob(RSA_SHA512_ALGORITHM, &signer.sign(data).to_vec())
        }),
    }
}

fn certificate(name: &'static str, host: HostKey, authority: &HostKey) -> HostKey {
    let mut reader = agent_crabs::wire::Reader::new(&host.blob);
    reader.str().unwrap();
    let mut blob = Vec::new();
    blob.put_str("ssh-ed25519-cert-v01@openssh.com");
    blob.put_string(&[9; 32]);
    blob.extend_from_slice(reader.remaining());
    blob.extend_from_slice(&7_u64.to_be_bytes());
    blob.put_u32(HOST_CERTIFICATE_TYPE);
    blob.put_str("host");
    blob.put_string(&[]);
    blob.extend_from_slice(&0_u64.to_be_bytes());
    blob.extend_from_slice(&u64::MAX.to_be_bytes());
    blob.put_string(&[]);
    blob.put_string(&[]);
    blob.put_string(&[]);
    blob.put_string(&authority.blob);
    let signature = (authority.sign)(&blob);
    blob.put_string(&signature);
    HostKey {
        name,
        blob,
        sign: host.sign,
    }
}

fn bind_contents(key: &HostKey, session_id: &[u8]) -> Vec<u8> {
    let mut contents = Vec::new();
    contents.put_string(&key.blob);
    contents.put_string(session_id);
    contents.put_string(&(key.sign)(session_id));
    contents.put_u8(1);
    contents
}

fn resident() -> usize {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status
        .lines()
        .find(|line| line.starts_with("VmRSS:"))
        .unwrap();
    line.split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<usize>()
        .unwrap()
        * KIB
}

fn report_memory(key: &HostKey) -> Vec<Session> {
    let binds: Vec<Vec<u8>> = (0..MAXIMUM_SESSION_BINDS)
        .map(|index| bind_contents(key, &[u8::try_from(index).unwrap(); 32]))
        .collect();
    let before = resident();
    let sessions: Vec<Session> = (0..SESSIONS_FOR_MEMORY)
        .map(|_| {
            let mut session = Session::default();
            for bind in &binds {
                session.bind(bind).unwrap();
            }
            session
        })
        .collect();
    let after = resident();
    let count = SESSIONS_FOR_MEMORY * MAXIMUM_SESSION_BINDS;
    eprintln!(
        "session/memory_{}: {count} binds, {} bytes resident per bind",
        key.name,
        after.saturating_sub(before) / count
    );
    black_box(sessions)
}

fn benches(criterion: &mut Criterion) {
    let ed25519_authority = ed25519(2);
    let rsa_authority = rsa("rsa4096", 4096);
    let keys = vec![
        ed25519(1),
        composite(),
        p256(),
        p384(),
        p521(),
        rsa("rsa2048", 2048),
        certificate("certificate-by-ed25519", ed25519(3), &ed25519_authority),
        certificate("certificate-by-rsa4096", ed25519(4), &rsa_authority),
        rsa_authority,
    ];
    let retained: Vec<Vec<Session>> = keys.iter().map(report_memory).collect();
    for key in &keys {
        let contents = bind_contents(key, &SESSION_ID);
        criterion.bench_function(&format!("session/bind_{}", key.name), |bencher| {
            bencher.iter(|| {
                let mut session = Session::default();
                black_box(session.bind(black_box(&contents)).unwrap());
            });
        });
    }
    criterion.bench_function("lock/lock_and_unlock", |bencher| {
        let lock = AgentLock::default();
        bencher.iter(|| {
            lock.lock(black_box(PASSPHRASE)).unwrap();
            lock.unlock(black_box(PASSPHRASE)).unwrap();
        });
    });
    drop(retained);
}

criterion_group!(session, benches);
criterion_main!(session);
