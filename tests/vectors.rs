#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::ops::Range;

use agent_crabs::armor;
use agent_crabs::composite::mldsa44_ed25519::{Mldsa44Ed25519PublicKey, Mldsa44Ed25519Seed};
use agent_crabs::composite::mldsa87_p384;
use agent_crabs::hostkey::HostKey;
use agent_crabs::key::{PublicKey, signature_blob};
use agent_crabs::keyfile::{AnyKeyFile, Mldsa87P384KeyFile};
use agent_crabs::keyfile::{HmacSecretOutput, KeyFile, SaltSecret, WrapFlags};
use agent_crabs::openssh_key::{self, PrivateKey};
use agent_crabs::sshsig::Signature;
use agent_crabs::wire::{Reader, Writer as _};
use base64ct::{Base64, Encoding as _};

const KEY_LABEL: &str = "OPENSSH PRIVATE KEY";
const SIGNATURE_LABEL: &str = "SSH SIGNATURE";
const COMPOSITE_KAT: &str = include_str!("data/openssh/composite.json");
const NAMESPACE: &str = include_str!("data/openssh/sshsig-namespace");
const SIGNED_DATA: &[u8] = include_bytes!("data/openssh/sshsig-signed-data");
const SK_KEY: &str = include_str!("data/openssh/sshkey-ed25519_sk1");
const SK_PUBLIC: &str = include_str!("data/openssh/sshkey-ed25519_sk1.pub");
const COMPOSITE_KEY: &str = include_str!("data/openssh/sshkey-mldsa44_ed25519_1");
const COMPOSITE_PUBLIC: &str = include_str!("data/openssh/sshkey-mldsa44_ed25519_1.pub");
const SK_SIGNATURE: &str = include_str!("data/openssh/sshsig-ed25519_sk.sig");
const COMPOSITE_SIGNATURE: &str = include_str!("data/openssh/sshsig-mldsa44-ed25519.sig");
const KEY_FILE_VECTOR: &str = include_str!("data/keyfile/vector-1");
const MLDSA87_KEY: &str = include_str!("data/openssh/sshkey-mldsa87_p384_1");
const MLDSA87_KEY_FILE_VECTOR: &str = include_str!("data/keyfile/vector-2");
const MLDSA87_PUBLIC: &str = include_str!("data/openssh/sshkey-mldsa87_p384_1.pub");
const MLDSA87_CERTIFICATE: &str = include_str!("data/openssh/sshkey-mldsa87_p384_1-cert.pub");
const MLDSA87_CERTIFICATE_FINGERPRINT: &str =
    include_str!("data/openssh/sshkey-mldsa87_p384_1-cert.fp");
const MLDSA87_SIGNATURE: &str = include_str!("data/openssh/sshsig-mldsa87-p384.sig");
const MLDSA87_CERTIFICATE_VALID_TIME: u64 = 1_000_000_000;
const MLDSA87_SAMPLE_STRIDE: usize = 61;
const MLDSA87_MAXIMUM_HINTS: usize = 75;
const MLDSA87_ROWS: usize = 8;
const MLDSA87_HINT_LENGTH: usize = MLDSA87_MAXIMUM_HINTS + MLDSA87_ROWS;
const VECTOR_SALT_SECRET_ID: &str = "7611dc7411d57395116c5d663853ee74";
const VECTOR_HMAC_SECRET_SALT: &str =
    "b4e403a844ec63bd58cbd26a1d4497502ae07a5639f53cae4a0d709e7f656ef3";
const VECTOR_DEVICE_OUTPUT: [u8; 32] = [0x44; 32];
const OPENSSH_MAGIC_LENGTH: usize = 15;
const NONE_STRING_LENGTH: usize = 8;

fn kat_value(name: &str) -> Vec<u8> {
    let marker = format!("\"{name}\": \"");
    let start = COMPOSITE_KAT.find(&marker).unwrap() + marker.len();
    let end = start + COMPOSITE_KAT[start..].find('"').unwrap();
    Base64::decode_vec(&COMPOSITE_KAT[start..end]).unwrap()
}

fn namespace() -> &'static str {
    NAMESPACE.trim()
}

fn public_key(line: &str) -> PublicKey {
    PublicKey::from_openssh_line(line).unwrap().0
}

#[test]
fn composite_kat_expands_the_seed_and_verifies() {
    let public = kat_value("pk");
    let seed = Mldsa44Ed25519Seed::from_bytes(kat_value("sk").as_slice().try_into().unwrap());
    assert_eq!(&seed.public_key().as_bytes()[..], &public[..]);
    let key = Mldsa44Ed25519PublicKey::from_bytes(public.as_slice().try_into().unwrap());
    let message = kat_value("m");
    key.verify(&message, kat_value("s").as_slice().try_into().unwrap())
        .unwrap();
    key.verify(&message, &seed.sign(&message).unwrap()).unwrap();
    assert!(
        key.verify(
            &message,
            kat_value("sWithContext").as_slice().try_into().unwrap()
        )
        .is_err()
    );
}

fn check_signature(armored: &str, public_line: &str) {
    let signature = Signature::from_armored(armored).unwrap();
    assert_eq!(signature.public_key, public_key(public_line));
    signature.verify(SIGNED_DATA, namespace()).unwrap();
    assert!(signature.verify(b"other data", namespace()).is_err());
    assert!(signature.verify(SIGNED_DATA, "other").is_err());
    assert_eq!(signature.to_armored(), armored);
}

#[test]
fn openssh_signatures_verify() {
    check_signature(
        include_str!("data/openssh/sshsig-ed25519.sig"),
        include_str!("data/openssh/sshsig-ed25519.pub"),
    );
    check_signature(
        SK_SIGNATURE,
        include_str!("data/openssh/sshsig-ed25519_sk.pub"),
    );
    check_signature(
        COMPOSITE_SIGNATURE,
        include_str!("data/openssh/sshsig-mldsa44-ed25519.pub"),
    );
}

fn check_key_file(private: &str, public_line: &str, fingerprint: Option<&str>) {
    let file = openssh_key::parse(private).unwrap();
    let (public_key, comment) = PublicKey::from_openssh_line(public_line).unwrap();
    assert_eq!(file.public_key, public_key);
    assert_eq!(file.comment, comment);
    if let Some(fingerprint) = fingerprint {
        assert!(fingerprint.contains(&public_key.fingerprint().to_string()));
    }
    match file.private_key {
        PrivateKey::MlDsa44Ed25519(seed) => {
            assert_eq!(PublicKey::MlDsa44Ed25519(seed.public_key()), public_key);
        }
        PrivateKey::MlDsa87P384(secret) => {
            assert_eq!(PublicKey::MlDsa87P384(secret.public_key()), public_key);
        }
        PrivateKey::SkEd25519 {
            application,
            flags,
            key_handle,
        } => {
            assert_eq!(&*application, "ssh:");
            assert_eq!(flags, 1);
            assert!(!key_handle.is_empty());
        }
    }
}

#[test]
fn openssh_key_files_parse() {
    check_key_file(
        SK_KEY,
        SK_PUBLIC,
        Some(include_str!("data/openssh/sshkey-ed25519_sk1.fp")),
    );
    check_key_file(
        include_str!("data/openssh/sshkey-ed25519_sk2"),
        include_str!("data/openssh/sshkey-ed25519_sk2.pub"),
        Some(include_str!("data/openssh/sshkey-ed25519_sk2.fp")),
    );
    check_key_file(
        COMPOSITE_KEY,
        COMPOSITE_PUBLIC,
        Some(include_str!("data/openssh/sshkey-mldsa44_ed25519_1.fp")),
    );
    check_key_file(
        include_str!("data/openssh/sshsig-ed25519_sk"),
        include_str!("data/openssh/sshsig-ed25519_sk.pub"),
        None,
    );
    check_key_file(
        include_str!("data/openssh/sshsig-mldsa44-ed25519"),
        include_str!("data/openssh/sshsig-mldsa44-ed25519.pub"),
        None,
    );
}

fn mutations(body: &[u8]) -> Vec<Vec<u8>> {
    let mut all: Vec<Vec<u8>> = (0..body.len())
        .map(|length| body[..length].to_vec())
        .collect();
    for index in 0..body.len() {
        for value in [0x00, 0x7f, 0x80, 0xff] {
            if body[index] != value {
                let mut changed = body.to_vec();
                changed[index] = value;
                all.push(changed);
            }
        }
    }
    let mut longer = body.to_vec();
    longer.push(0);
    all.push(longer);
    all
}

#[test]
fn changed_key_files_keep_their_public_key_or_fail() {
    for (private, public_line) in [(SK_KEY, SK_PUBLIC), (COMPOSITE_KEY, COMPOSITE_PUBLIC)] {
        let expected = public_key(public_line);
        let body = armor::decode(private, KEY_LABEL).unwrap();
        for changed in mutations(&body) {
            if let Ok(file) = openssh_key::parse(&armor::encode(&changed, KEY_LABEL)) {
                assert_eq!(file.public_key, expected);
            }
        }
    }
}

#[test]
fn changed_signatures_do_not_verify() {
    for armored in [SK_SIGNATURE, COMPOSITE_SIGNATURE] {
        let body = armor::decode(armored, SIGNATURE_LABEL).unwrap();
        for changed in mutations(&body) {
            if let Ok(signature) = Signature::parse(&changed) {
                assert!(signature.verify(SIGNED_DATA, namespace()).is_err());
            }
        }
    }
}

#[test]
fn mldsa87_p384_signatures_verify() {
    check_signature(
        MLDSA87_SIGNATURE,
        include_str!("data/openssh/sshsig-mldsa87-p384.pub"),
    );
}

#[test]
fn mldsa87_p384_key_files_parse() {
    check_key_file(
        MLDSA87_KEY,
        MLDSA87_PUBLIC,
        Some(include_str!("data/openssh/sshkey-mldsa87_p384_1.fp")),
    );
    check_key_file(
        include_str!("data/openssh/sshkey-mldsa87_p384_2"),
        include_str!("data/openssh/sshkey-mldsa87_p384_2.pub"),
        Some(include_str!("data/openssh/sshkey-mldsa87_p384_2.fp")),
    );
    check_key_file(
        include_str!("data/openssh/sshsig-mldsa87-p384"),
        include_str!("data/openssh/sshsig-mldsa87-p384.pub"),
        None,
    );
}

#[test]
fn mldsa87_p384_host_certificate_is_verified() {
    let mut fields = MLDSA87_CERTIFICATE.split_whitespace();
    assert_eq!(fields.next(), Some("ssh-mldsa87-p384-cert"));
    let blob = Base64::decode_vec(fields.next().unwrap()).unwrap();
    let host_key = HostKey::parse(&blob).unwrap();
    assert_eq!(
        host_key.fingerprint(),
        public_key(MLDSA87_PUBLIC).fingerprint()
    );
    assert!(MLDSA87_CERTIFICATE_FINGERPRINT.contains(&host_key.fingerprint().to_string()));
    let certificate = host_key.certificate().unwrap();
    assert!(certificate.permits_host(&blob, "host1", MLDSA87_CERTIFICATE_VALID_TIME));
    assert!(certificate.permits_host(&blob, "host2", MLDSA87_CERTIFICATE_VALID_TIME));
    assert!(!certificate.permits_host(&blob, "host3", MLDSA87_CERTIFICATE_VALID_TIME));

    let PrivateKey::MlDsa87P384(secret) = openssh_key::parse(MLDSA87_KEY).unwrap().private_key
    else {
        panic!("the vector is not an ML-DSA-87 and P-384 key");
    };
    let signature = signature_blob(mldsa87_p384::ALGORITHM, &secret.sign(b"session").unwrap());
    host_key.verify(b"session", &signature).unwrap();
    assert!(host_key.verify(b"other session", &signature).is_err());
}

fn position(body: &[u8], part: &[u8]) -> usize {
    body.windows(part.len())
        .position(|window| window == part)
        .unwrap()
}

fn mldsa87_p384_large_parts(body: &[u8]) -> [Range<usize>; 2] {
    let signature = Signature::parse(body).unwrap();
    let PublicKey::MlDsa87P384(key) = &signature.public_key else {
        panic!("the vector is not an ML-DSA-87 and P-384 signature");
    };
    let mldsa87_key = &key.as_bytes()[..mldsa87_p384::MLDSA87_PUBLIC_KEY_LENGTH];
    let mut blob = Reader::new(&signature.signature_blob);
    blob.str().unwrap();
    let mldsa87_signature =
        &blob.string().unwrap()[..mldsa87_p384::MLDSA87_SIGNATURE_LENGTH - MLDSA87_HINT_LENGTH];
    let key_start = position(body, mldsa87_key);
    let signature_start = position(body, mldsa87_signature);
    [
        key_start..key_start + mldsa87_key.len(),
        signature_start..signature_start + mldsa87_signature.len(),
    ]
}

fn sampled_mutations(body: &[u8]) -> Vec<Vec<u8>> {
    let large_parts = mldsa87_p384_large_parts(body);
    let sampled = |index: usize| {
        index.is_multiple_of(MLDSA87_SAMPLE_STRIDE)
            || !large_parts.iter().any(|part| part.contains(&index))
    };
    let mut all: Vec<Vec<u8>> = (0..body.len())
        .filter(|length| sampled(*length))
        .map(|length| body[..length].to_vec())
        .collect();
    for index in (0..body.len()).filter(|index| sampled(*index)) {
        for value in [0x00, 0x7f, 0x80, 0xff] {
            if body[index] != value {
                let mut changed = body.to_vec();
                changed[index] = value;
                all.push(changed);
            }
        }
    }
    let mut longer = body.to_vec();
    longer.push(0);
    all.push(longer);
    all
}

#[test]
fn changed_mldsa87_p384_key_files_keep_their_public_key_or_fail() {
    let expected = public_key(MLDSA87_PUBLIC);
    let body = armor::decode(MLDSA87_KEY, KEY_LABEL).unwrap();
    for changed in mutations(&body) {
        if let Ok(file) = openssh_key::parse(&armor::encode(&changed, KEY_LABEL)) {
            assert_eq!(file.public_key, expected);
        }
    }
}

#[test]
fn changed_mldsa87_p384_signatures_do_not_verify() {
    let body = armor::decode(MLDSA87_SIGNATURE, SIGNATURE_LABEL).unwrap();
    for changed in sampled_mutations(&body) {
        if let Ok(signature) = Signature::parse(&changed) {
            assert!(signature.verify(SIGNED_DATA, namespace()).is_err());
        }
    }
}

#[test]
fn key_file_structure_errors_are_detected() {
    let body = armor::decode(COMPOSITE_KEY, KEY_LABEL).unwrap();
    let mut trailing = body.to_vec();
    trailing.push(0);
    assert!(openssh_key::parse(&armor::encode(&trailing, KEY_LABEL)).is_err());
    let kdf_start = OPENSSH_MAGIC_LENGTH + NONE_STRING_LENGTH;
    let mut bcrypt = body[..kdf_start].to_vec();
    bcrypt.put_str("bcrypt");
    bcrypt.extend_from_slice(&body[kdf_start + NONE_STRING_LENGTH..]);
    assert!(openssh_key::parse(&armor::encode(&bcrypt, KEY_LABEL)).is_err());
    let PublicKey::MlDsa44Ed25519(expected) = public_key(COMPOSITE_PUBLIC) else {
        panic!("the vector is not a composite key");
    };
    let public = expected.as_bytes();
    let inner = body
        .windows(public.len())
        .rposition(|window| window == &public[..])
        .unwrap();
    let mut changed_inner = body.to_vec();
    changed_inner[inner] ^= 1;
    assert!(openssh_key::parse(&armor::encode(&changed_inner, KEY_LABEL)).is_err());
}

#[test]
fn signature_structure_errors_are_detected() {
    let body = armor::decode(SK_SIGNATURE, SIGNATURE_LABEL).unwrap();
    let mut trailing = body.to_vec();
    trailing.push(0);
    assert!(Signature::parse(&trailing).is_err());
    let signature = Signature::from_armored(SK_SIGNATURE).unwrap();
    let mut longer_blob = signature.signature_blob.clone();
    longer_blob.push(0);
    let mut shorter_blob = signature.signature_blob.clone();
    shorter_blob.pop();
    for blob in [longer_blob, shorter_blob] {
        let changed = Signature {
            signature_blob: blob,
            ..signature.clone()
        };
        assert!(changed.verify(SIGNED_DATA, namespace()).is_err());
    }
}

#[test]
fn public_key_lines_allow_several_spaces() {
    let line = SK_PUBLIC.replacen(' ', " \t  ", 2);
    let (key, comment) = PublicKey::from_openssh_line(&line).unwrap();
    assert_eq!(key, public_key(SK_PUBLIC));
    assert_eq!(comment, PublicKey::from_openssh_line(SK_PUBLIC).unwrap().1);
}

#[test]
fn comments_that_are_not_utf8_are_accepted() {
    let body = armor::decode(SK_KEY, KEY_LABEL).unwrap();
    let comment = openssh_key::parse(SK_KEY).unwrap().comment;
    let position = body
        .windows(comment.len())
        .position(|window| window == comment.as_bytes())
        .unwrap();
    let mut changed = body.to_vec();
    changed[position] = 0xe9;
    let file = openssh_key::parse(&armor::encode(&changed, KEY_LABEL)).unwrap();
    assert!(file.comment.starts_with('\u{fffd}'));
    changed[position] = 0;
    assert!(openssh_key::parse(&armor::encode(&changed, KEY_LABEL)).is_err());
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        write!(text, "{byte:02x}").unwrap();
        text
    })
}

#[test]
fn an_independently_written_key_file_decrypts() {
    let file = KeyFile::from_armored(KEY_FILE_VECTOR).unwrap();
    assert_eq!(file.to_armored(), KEY_FILE_VECTOR);
    assert_eq!(file.comment(), "vector@agent-crabs");
    let wrap = &file.wraps()[0];
    assert_eq!(&*wrap.credential.credential_id, b"vector credential");
    assert_eq!(wrap.credential.flags, WrapFlags::new(true, false));
    assert_eq!(wrap.credential.aaguid, [0x33; 16]);
    assert_eq!(&*wrap.credential.label, "Vector Key");
    let salt_secret =
        SaltSecret::from_bytes(&std::array::from_fn(|index| u8::try_from(index).unwrap()));
    assert_eq!(hex(&salt_secret.id()), VECTOR_SALT_SECRET_ID);
    assert_eq!(hex(file.salt_secret_id()), VECTOR_SALT_SECRET_ID);
    let salt = file.salt(&salt_secret, 0).unwrap();
    assert_eq!(hex(salt.as_bytes()), VECTOR_HMAC_SECRET_SALT);
    let seed = file
        .decrypt(0, &HmacSecretOutput::from_bytes(&VECTOR_DEVICE_OUTPUT))
        .unwrap();
    let PrivateKey::MlDsa44Ed25519(expected) =
        openssh_key::parse(COMPOSITE_KEY).unwrap().private_key
    else {
        panic!("the OpenSSH vector is a composite key");
    };
    assert_eq!(seed.as_bytes(), expected.as_bytes());
    let mut other_output = VECTOR_DEVICE_OUTPUT;
    other_output[0] ^= 1;
    assert!(
        file.decrypt(0, &HmacSecretOutput::from_bytes(&other_output))
            .is_err()
    );
}

#[test]
fn an_independently_written_mldsa87_p384_key_file_decrypts() {
    let file = Mldsa87P384KeyFile::from_armored(MLDSA87_KEY_FILE_VECTOR).unwrap();
    assert_eq!(file.to_armored(), MLDSA87_KEY_FILE_VECTOR);
    assert_eq!(file.comment(), "vector@agent-crabs");
    assert_eq!(file.ssh_public_key(), public_key(MLDSA87_PUBLIC));
    let wrap = &file.wraps()[0];
    assert_eq!(&*wrap.credential.credential_id, b"vector credential");
    assert_eq!(&*wrap.credential.label, "Vector Key");
    let salt_secret =
        SaltSecret::from_bytes(&std::array::from_fn(|index| u8::try_from(index).unwrap()));
    assert_eq!(hex(file.salt_secret_id()), VECTOR_SALT_SECRET_ID);
    let salt = file.salt(&salt_secret, 0).unwrap();
    assert_eq!(hex(salt.as_bytes()), VECTOR_HMAC_SECRET_SALT);
    let secret = file
        .decrypt(0, &HmacSecretOutput::from_bytes(&VECTOR_DEVICE_OUTPUT))
        .unwrap();
    let PrivateKey::MlDsa87P384(expected) = openssh_key::parse(MLDSA87_KEY).unwrap().private_key
    else {
        panic!("the OpenSSH vector is an ML-DSA-87 and P-384 key");
    };
    assert_eq!(secret.as_bytes(), expected.as_bytes());
    let mut other_output = VECTOR_DEVICE_OUTPUT;
    other_output[0] ^= 1;
    assert!(
        file.decrypt(0, &HmacSecretOutput::from_bytes(&other_output))
            .is_err()
    );

    assert_eq!(
        AnyKeyFile::from_armored(MLDSA87_KEY_FILE_VECTOR),
        Ok(AnyKeyFile::MlDsa87P384(file))
    );
    assert!(KeyFile::from_armored(MLDSA87_KEY_FILE_VECTOR).is_err());
    assert!(Mldsa87P384KeyFile::from_armored(KEY_FILE_VECTOR).is_err());
    assert!(matches!(
        AnyKeyFile::from_armored(KEY_FILE_VECTOR),
        Ok(AnyKeyFile::MlDsa44Ed25519(_))
    ));
}
