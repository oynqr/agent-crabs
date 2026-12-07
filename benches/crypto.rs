#![forbid(unsafe_code)]

use std::hint::black_box;

use agent_crabs::composite::mldsa44_ed25519::Mldsa44Ed25519Seed;
use agent_crabs::composite::mldsa87_p384::{
    Mldsa87P384PublicKey, Mldsa87P384Secret, SECRET_LENGTH,
};
use agent_crabs::keyfile::{
    Credential, HmacSecretOutput, KeyFile, NewKeyFile, RP_ID, SaltSecret, WrapFlags,
};
use criterion::{Criterion, criterion_group, criterion_main};

const MESSAGE: &[u8] = b"SSHSIG benchmark message of a typical length for a git commit";
const DEVICE_OUTPUT: [u8; 32] = [0x44; 32];

fn seed() -> Mldsa44Ed25519Seed {
    Mldsa44Ed25519Seed::from_bytes(&[0x5a; 64])
}

fn mldsa87_p384_secret() -> Mldsa87P384Secret {
    Mldsa87P384Secret::from_bytes(&[0x5a; SECRET_LENGTH]).unwrap()
}

fn key_file(salt_secret: &SaltSecret) -> KeyFile {
    let new = NewKeyFile::new(salt_secret).unwrap();
    let pending = new.prepare_wrap(salt_secret).unwrap();
    let credential = Credential {
        rp_id: RP_ID.into(),
        credential_id: vec![7; 64].into(),
        flags: WrapFlags::new(true, false),
        aaguid: [1; 16],
        label: "Benchmark Key".into(),
    };
    new.finish(
        &seed(),
        "bench@agent-crabs",
        vec![(
            credential,
            pending,
            HmacSecretOutput::from_bytes(&DEVICE_OUTPUT),
        )],
    )
    .unwrap()
}

fn composite(criterion: &mut Criterion) {
    let seed = seed();
    let public_key = seed.public_key();
    let signature = seed.sign(MESSAGE).unwrap();
    criterion.bench_function("composite/public_key_from_seed", |bench| {
        bench.iter(|| {
            black_box(Mldsa44Ed25519Seed::from_bytes(black_box(seed.as_bytes())).public_key())
        });
    });
    criterion.bench_function("composite/sign", |bench| {
        bench.iter(|| black_box(seed.sign(black_box(MESSAGE)).unwrap()));
    });
    criterion.bench_function("composite/verify", |bench| {
        bench.iter(|| public_key.verify(black_box(MESSAGE), &signature).unwrap());
    });
}

fn composite_mldsa87_p384(criterion: &mut Criterion) {
    let secret = mldsa87_p384_secret();
    let signing_key = secret.signing_key();
    let public_key = secret.public_key();
    let signature = secret.sign(MESSAGE).unwrap();
    criterion.bench_function("composite87/public_key_from_secret", |bench| {
        bench.iter(|| {
            black_box(
                Mldsa87P384Secret::from_bytes(black_box(secret.as_bytes()))
                    .unwrap()
                    .public_key(),
            )
        });
    });
    criterion.bench_function("composite87/public_key_from_bytes", |bench| {
        bench.iter(|| {
            black_box(Mldsa87P384PublicKey::from_bytes(black_box(public_key.as_bytes())).unwrap())
        });
    });
    criterion.bench_function("composite87/sign", |bench| {
        bench.iter(|| black_box(secret.sign(black_box(MESSAGE)).unwrap()));
    });
    criterion.bench_function("composite87/sign_expanded", |bench| {
        bench.iter(|| black_box(signing_key.sign(black_box(MESSAGE)).unwrap()));
    });
    criterion.bench_function("composite87/verify", |bench| {
        bench.iter(|| public_key.verify(black_box(MESSAGE), &signature).unwrap());
    });
}

fn key_files(criterion: &mut Criterion) {
    let salt_secret = SaltSecret::from_bytes(&[3; 32]);
    let file = key_file(&salt_secret);
    let armored = file.to_armored();
    let output = HmacSecretOutput::from_bytes(&DEVICE_OUTPUT);
    criterion.bench_function("keyfile/from_armored", |bench| {
        bench.iter(|| black_box(KeyFile::from_armored(black_box(&armored)).unwrap()));
    });
    criterion.bench_function("keyfile/to_armored", |bench| {
        bench.iter(|| black_box(file.to_armored()));
    });
    criterion.bench_function("keyfile/salt", |bench| {
        bench.iter(|| black_box(file.salt(&salt_secret, 0).unwrap()));
    });
    criterion.bench_function("keyfile/unwrap_dek", |bench| {
        bench.iter(|| black_box(file.unwrap_dek(0, &output).unwrap()));
    });
    criterion.bench_function("keyfile/decrypt", |bench| {
        bench.iter(|| black_box(file.decrypt(0, &output).unwrap()));
    });
    criterion.bench_function("keyfile/load_and_sign", |bench| {
        bench.iter(|| {
            let file = KeyFile::from_armored(&armored).unwrap();
            let seed = file.decrypt(0, &output).unwrap();
            black_box(seed.sign(MESSAGE).unwrap())
        });
    });
    criterion.bench_function("keyfile/load_and_sign_once_expanded", |bench| {
        bench.iter(|| {
            let file = KeyFile::from_armored(&armored).unwrap();
            let signing_key = file.decrypt_signing_key(0, &output).unwrap();
            black_box(signing_key.sign(MESSAGE).unwrap())
        });
    });
}

criterion_group!(benches, composite, composite_mldsa87_p384, key_files);
criterion_main!(benches);
