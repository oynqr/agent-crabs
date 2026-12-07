use std::sync::Arc;
use std::time::Duration;

use super::super::keys::{KeyConstraints, KeySource, StoredKey};
use super::super::signer_tests::{
    MESSAGE, SALT, connect, loaded, pin_responder, prompt_kinds, setup, sign, silent, soft,
    with_pin,
};
use super::*;
use crate::composite::mldsa44_ed25519::Mldsa44Ed25519Seed;
use crate::composite::mldsa87_p384::{self, Mldsa87P384Secret};
use crate::composite::{self};
use crate::ctap::emulator::Config;
use crate::key::PublicKey;
use crate::keyfile::{
    AnyKeyFile, KeyFile, Mldsa44Ed25519Algorithm, Mldsa87P384Algorithm, Mldsa87P384KeyFile,
};
use crate::prompt::DaemonMessage;

const NEW_SEED: [u8; composite::mldsa44_ed25519::SEED_LENGTH] =
    [0x77; composite::mldsa44_ed25519::SEED_LENGTH];
const NEW_COMMENT: &str = "new@test";
const PROMPT_SETTLE: Duration = Duration::from_millis(100);

fn request(minimum_devices: usize, user_verification: bool) -> CreateRequest<'static> {
    CreateRequest {
        comment: NEW_COMMENT,
        minimum_devices,
        user_verification,
        salt_secret: Arc::new(SaltSecret::from_bytes(&SALT)),
        peer: Peer {
            pid: std::process::id(),
            uid: 0,
            gid: 0,
        },
        client: None,
    }
}

fn seed() -> Mldsa44Ed25519Seed {
    Mldsa44Ed25519Seed::from_bytes(&NEW_SEED)
}

fn count(kinds: &[String], kind: &str) -> usize {
    kinds.iter().filter(|shown| shown.starts_with(kind)).count()
}

#[test]
fn every_connected_security_key_can_decrypt_a_new_key() {
    let first = soft(Config::default());
    let second = soft(Config::default());
    let both = setup(vec![first.clone(), second.clone()]);
    let broker = connect(&both.registry, silent());
    let created = create(&both.signer, &request(2, false), seed()).unwrap();
    std::thread::sleep(PROMPT_SETTLE);
    assert_eq!(created.skipped, Vec::<String>::new());
    assert_eq!(created.file.comment(), NEW_COMMENT);
    let labels: Vec<&str> = created
        .file
        .wraps()
        .iter()
        .map(|wrap| &*wrap.credential.label)
        .collect();
    assert_eq!(labels, ["soft 0", "soft 1"]);
    for wrap in created.file.wraps() {
        assert!(!wrap.credential.flags.uv_required());
        assert!(!wrap.credential.flags.cred_protect_pin());
    }
    assert_eq!(count(&prompt_kinds(&broker), "Touch"), 4);
    let fingerprint = PublicKey::MlDsa44Ed25519(seed().public_key())
        .fingerprint()
        .to_string();
    let prompts: Vec<Prompt> = broker
        .received()
        .into_iter()
        .filter_map(|message| match message {
            DaemonMessage::Prompt(prompt) => Some(*prompt),
            _ => None,
        })
        .collect();
    assert!(
        prompts
            .iter()
            .all(|prompt| prompt.key.fingerprint == fingerprint)
    );
    assert!(
        prompts
            .iter()
            .all(|prompt| prompt.key.comment == NEW_COMMENT)
    );
    let Purpose::Management { operation } = &prompts[0].purpose else {
        panic!("the prompt has no management purpose");
    };
    assert!(operation.contains("security key 1 of 2"), "{operation}");
    let key = loaded(created.file);
    for device in [first, second] {
        let only = setup(vec![device]);
        let _broker = connect(&only.registry, silent());
        let blob = sign(&only.signer, &key).unwrap();
        key.public_key.verify(MESSAGE, &blob).unwrap();
    }
}

#[test]
fn too_few_security_keys_stop_the_key_before_a_touch() {
    let single = setup(vec![soft(Config::default())]);
    let broker = connect(&single.registry, silent());
    let error = create(&single.signer, &request(2, false), seed())
        .unwrap_err()
        .to_string();
    assert_eq!(
        error,
        "The request needs at least 2 usable security keys, but 1 usable security key is connected."
    );
    std::thread::sleep(PROMPT_SETTLE);
    assert_eq!(prompt_kinds(&broker), Vec::<String>::new());
}

#[test]
fn user_verification_asks_for_the_pin_once() {
    let device = with_pin(Config::default());
    let single = setup(vec![device]);
    let broker = connect(&single.registry, pin_responder());
    let created = create(&single.signer, &request(1, true), seed()).unwrap();
    std::thread::sleep(PROMPT_SETTLE);
    let kinds = prompt_kinds(&broker);
    assert_eq!(count(&kinds, "Pin"), 1, "{kinds:?}");
    assert_eq!(count(&kinds, "Touch"), 2, "{kinds:?}");
    let flags = created.file.wraps()[0].credential.flags;
    assert!(flags.uv_required());
    assert!(flags.cred_protect_pin());
    let key = loaded(created.file);
    let blob = sign(&single.signer, &key).unwrap();
    key.public_key.verify(MESSAGE, &blob).unwrap();
}

#[test]
fn a_pin_for_creation_does_not_make_the_key_need_the_pin() {
    let device = with_pin(Config {
        make_credential_uv_not_required: false,
        ..Config::default()
    });
    let single = setup(vec![device]);
    let _broker = connect(&single.registry, pin_responder());
    let created = create(&single.signer, &request(1, false), seed()).unwrap();
    let flags = created.file.wraps()[0].credential.flags;
    assert!(!flags.uv_required());
    let key = loaded(created.file);
    let blob = sign(&single.signer, &key).unwrap();
    key.public_key.verify(MESSAGE, &blob).unwrap();
}

#[test]
fn without_a_prompt_program_no_key_is_made() {
    let single = setup(vec![soft(Config::default())]);
    assert_eq!(
        create(&single.signer, &request(1, false), seed())
            .unwrap_err()
            .to_string(),
        NO_PROMPT_BROKER
    );
}

#[test]
fn labels_are_printable_and_short() {
    assert_eq!(label("  YubiKey\u{1b}[31m 5 "), "YubiKey[31m 5");
    assert_eq!(label("\u{200b}"), UNNAMED_LABEL);
    let long = "x".repeat(MAXIMUM_LABEL_LENGTH + 10);
    assert_eq!(label(&long).len(), MAXIMUM_LABEL_LENGTH);
}

fn add_request(key: &Arc<LoadedKey>) -> AddRequest<'static> {
    AddRequest {
        key: Arc::clone(key),
        user_verification: false,
        salt_secret: Arc::new(SaltSecret::from_bytes(&SALT)),
        peer: Peer {
            pid: std::process::id(),
            uid: 0,
            gid: 0,
        },
        client: None,
    }
}

#[test]
fn a_new_security_key_can_decrypt_an_existing_key() {
    let first = soft(Config::default());
    let second = soft(Config::default());
    let old = setup(vec![first.clone()]);
    let _old_broker = connect(&old.registry, silent());
    let created = create(&old.signer, &request(1, false), seed()).unwrap();
    let key = loaded(created.file);
    let both = setup(vec![first, second.clone()]);
    let broker = connect(&both.registry, silent());
    let added = add(&both.signer, &add_request(&key)).unwrap();
    std::thread::sleep(PROMPT_SETTLE);
    assert_eq!(added.label, "soft 1");
    let labels: Vec<&str> = added
        .file
        .wraps()
        .iter()
        .map(|wrap| &*wrap.credential.label)
        .collect();
    assert_eq!(labels, ["soft 0", "soft 1"]);
    assert_eq!(count(&prompt_kinds(&broker), "Touch"), 3);
    let new_key = loaded(added.file);
    let only = setup(vec![second]);
    let _broker = connect(&only.registry, silent());
    let blob = sign(&only.signer, &new_key).unwrap();
    new_key.public_key.verify(MESSAGE, &blob).unwrap();
}

#[test]
fn a_security_key_that_the_key_uses_is_not_added_again() {
    let first = soft(Config::default());
    let single = setup(vec![first]);
    let broker = connect(&single.registry, silent());
    let created = create(&single.signer, &request(1, false), seed()).unwrap();
    let key = loaded(created.file);
    std::thread::sleep(PROMPT_SETTLE);
    let before = prompt_kinds(&broker).len();
    let error = add::<Mldsa44Ed25519Algorithm>(&single.signer, &add_request(&key))
        .unwrap_err()
        .to_string();
    assert_eq!(error, SignError::NoNewDevice.to_string());
    std::thread::sleep(PROMPT_SETTLE);
    assert_eq!(prompt_kinds(&broker).len(), before);
}

#[test]
fn a_pin_protected_key_asks_for_the_pin_to_exclude_its_credentials() {
    let first = with_pin(Config::default());
    let second = soft(Config::default());
    let old = setup(vec![first.clone()]);
    let _old_broker = connect(&old.registry, pin_responder());
    let created = create(&old.signer, &request(1, true), seed()).unwrap();
    assert!(created.file.wraps()[0].credential.flags.cred_protect_pin());
    let key = loaded(created.file);
    let only_first = setup(vec![first]);
    let _broker = connect(&only_first.registry, pin_responder());
    let error = add::<Mldsa44Ed25519Algorithm>(&only_first.signer, &add_request(&key))
        .unwrap_err()
        .to_string();
    assert_eq!(error, SignError::Excluded.to_string());
    let only_second = setup(vec![second.clone()]);
    let _broker = connect(&only_second.registry, silent());
    assert_eq!(
        add::<Mldsa44Ed25519Algorithm>(&only_second.signer, &add_request(&key))
            .unwrap_err()
            .to_string(),
        SignError::NoDevice.to_string()
    );
}

fn prove_request(key: &Arc<LoadedKey>, file: KeyFile) -> ProveRequest<'static, KeyFile> {
    ProveRequest {
        key: Arc::clone(key),
        file,
        operation: "remove a security key".into(),
        salt_secret: Arc::new(SaltSecret::from_bytes(&SALT)),
        peer: Peer {
            pid: std::process::id(),
            uid: 0,
            gid: 0,
        },
        client: None,
    }
}

#[test]
fn a_proof_needs_a_security_key_of_the_remaining_wraps() {
    let first = soft(Config::default());
    let second = soft(Config::default());
    let both = setup(vec![first.clone(), second.clone()]);
    let _broker = connect(&both.registry, silent());
    let created = create(&both.signer, &request(2, false), seed()).unwrap();
    let mut remaining = created.file.clone();
    remaining.remove_wrap(0).unwrap();
    let key = loaded(created.file);
    let only_first = setup(vec![first]);
    let _first_broker = connect(&only_first.registry, silent());
    assert_eq!(
        prove(&only_first.signer, prove_request(&key, remaining.clone()))
            .unwrap_err()
            .to_string(),
        SignError::NoDevice.to_string()
    );
    let only_second = setup(vec![second]);
    let broker = connect(&only_second.registry, silent());
    prove(&only_second.signer, prove_request(&key, remaining)).unwrap();
    std::thread::sleep(PROMPT_SETTLE);
    assert_eq!(count(&prompt_kinds(&broker), "Touch"), 1);
}

#[test]
fn a_security_key_with_always_uv_can_be_added() {
    let first = soft(Config::default());
    let strict = with_pin(Config {
        always_uv: true,
        ..Config::default()
    });
    let old = setup(vec![first.clone()]);
    let _old_broker = connect(&old.registry, silent());
    let key = loaded(
        create(&old.signer, &request(1, false), seed())
            .unwrap()
            .file,
    );
    let both = setup(vec![first, strict.clone()]);
    let _broker = connect(&both.registry, pin_responder());
    let added = add(&both.signer, &add_request(&key)).unwrap();
    let flags = added.file.wraps()[1].credential.flags;
    assert!(flags.uv_required());
    let new_key = loaded(added.file);
    let only = setup(vec![strict]);
    let _only_broker = connect(&only.registry, pin_responder());
    let blob = sign(&only.signer, &new_key).unwrap();
    new_key.public_key.verify(MESSAGE, &blob).unwrap();
}

#[test]
fn a_key_that_always_needs_the_pin_gets_no_weaker_security_key() {
    let device = with_pin(Config::default());
    let single = setup(vec![device]);
    let _broker = connect(&single.registry, pin_responder());
    let strict = create(&single.signer, &request(1, true), seed())
        .unwrap()
        .file;
    let plain = create(&single.signer, &request(1, false), seed())
        .unwrap()
        .file;
    assert!(wrap_verification(&strict, false));
    assert!(!wrap_verification(&plain, false));
    assert!(wrap_verification(&plain, true));
}

#[test]
fn a_mixed_key_excludes_its_pin_protected_credential() {
    let plain = soft(Config::default());
    let protected = with_pin(Config::default());
    let old = setup(vec![plain.clone()]);
    let _old_broker = connect(&old.registry, silent());
    let key = loaded(
        create(&old.signer, &request(1, false), seed())
            .unwrap()
            .file,
    );
    let both = setup(vec![plain, protected]);
    let _broker = connect(&both.registry, pin_responder());
    let mut strict = add_request(&key);
    strict.user_verification = true;
    let added = add(&both.signer, &strict).unwrap();
    assert!(added.file.wraps()[1].credential.flags.cred_protect_pin());
    assert!(!added.file.wraps()[0].credential.flags.uv_required());
    let mixed = loaded(added.file);
    assert_eq!(
        add::<Mldsa44Ed25519Algorithm>(&both.signer, &add_request(&mixed))
            .unwrap_err()
            .to_string(),
        SignError::Excluded.to_string()
    );
}

#[test]
fn a_key_that_always_needs_the_pin_skips_a_security_key_without_a_pin() {
    let first = with_pin(Config::default());
    let old = setup(vec![first.clone()]);
    let _old_broker = connect(&old.registry, pin_responder());
    let key = loaded(create(&old.signer, &request(1, true), seed()).unwrap().file);
    let plain = soft(Config::default());
    let mixed = setup(vec![first.clone(), plain]);
    let _mixed_broker = connect(&mixed.registry, pin_responder());
    assert_eq!(
        add::<Mldsa44Ed25519Algorithm>(&mixed.signer, &add_request(&key))
            .unwrap_err()
            .to_string(),
        SignError::NoVerifyingDevice.to_string()
    );
    let only_first = setup(vec![first]);
    let _first_broker = connect(&only_first.registry, pin_responder());
    assert_eq!(
        add::<Mldsa44Ed25519Algorithm>(&only_first.signer, &add_request(&key))
            .unwrap_err()
            .to_string(),
        SignError::Excluded.to_string()
    );
}

#[test]
fn a_security_key_without_a_pin_is_refused_before_a_touch() {
    let first = soft(Config::default());
    let old = setup(vec![first.clone()]);
    let _old_broker = connect(&old.registry, silent());
    let key = loaded(
        create(&old.signer, &request(1, false), seed())
            .unwrap()
            .file,
    );
    let plain = soft(Config::default());
    let both = setup(vec![first, plain]);
    let broker = connect(&both.registry, silent());
    let mut strict = add_request(&key);
    strict.user_verification = true;
    assert_eq!(
        add::<Mldsa44Ed25519Algorithm>(&both.signer, &strict)
            .unwrap_err()
            .to_string(),
        SignError::NoVerifyingDevice.to_string()
    );
    std::thread::sleep(PROMPT_SETTLE);
    assert_eq!(count(&prompt_kinds(&broker), "Touch"), 0);
}

const NEW_MLDSA87_P384_SECRET: [u8; mldsa87_p384::SECRET_LENGTH] =
    [0x78; mldsa87_p384::SECRET_LENGTH];

fn mldsa87_p384_secret() -> Mldsa87P384Secret {
    Mldsa87P384Secret::from_bytes(&NEW_MLDSA87_P384_SECRET).unwrap()
}

fn loaded_mldsa87_p384(file: Mldsa87P384KeyFile) -> Arc<LoadedKey> {
    let file = AnyKeyFile::from(file);
    Arc::new(LoadedKey {
        public_key: file.ssh_public_key(),
        comment: file.comment().to_owned(),
        stored: StoredKey::from(file),
        source: KeySource::State,
        path: std::path::PathBuf::new(),
        constraints: KeyConstraints::default(),
    })
}

#[test]
fn mldsa87_p384_keys_are_made_extended_and_proved_with_security_keys() {
    let first = soft(Config::default());
    let second = soft(Config::default());
    let old = setup(vec![first.clone()]);
    let old_broker = connect(&old.registry, silent());
    let created = create(&old.signer, &request(1, false), mldsa87_p384_secret()).unwrap();
    std::thread::sleep(PROMPT_SETTLE);
    assert_eq!(created.file.comment(), NEW_COMMENT);
    assert_eq!(
        *created.file.public_key(),
        mldsa87_p384_secret().public_key()
    );
    let fingerprint = created.file.ssh_public_key().fingerprint().to_string();
    let prompts: Vec<Prompt> = old_broker
        .received()
        .into_iter()
        .filter_map(|message| match message {
            DaemonMessage::Prompt(prompt) => Some(*prompt),
            _ => None,
        })
        .collect();
    assert_eq!(count(&prompt_kinds(&old_broker), "Touch"), 2);
    assert!(prompts.iter().all(|prompt| {
        prompt.key.fingerprint == fingerprint && prompt.key.algorithm == mldsa87_p384::ALGORITHM
    }));
    let key = loaded_mldsa87_p384(created.file);
    assert_eq!(
        add::<Mldsa44Ed25519Algorithm>(&old.signer, &add_request(&key))
            .unwrap_err()
            .to_string(),
        SignError::NotEncrypted.to_string()
    );
    let both = setup(vec![first, second.clone()]);
    let _broker = connect(&both.registry, silent());
    let added = add::<Mldsa87P384Algorithm>(&both.signer, &add_request(&key)).unwrap();
    assert_eq!(added.label, "soft 1");
    assert_eq!(added.file.wraps().len(), 2);
    let new_key = loaded_mldsa87_p384(added.file.clone());
    let only = setup(vec![second]);
    let only_broker = connect(&only.registry, silent());
    let blob = sign(&only.signer, &new_key).unwrap();
    new_key.public_key.verify(MESSAGE, &blob).unwrap();
    let mut remaining = added.file;
    remaining.remove_wrap(0).unwrap();
    prove(
        &only.signer,
        ProveRequest {
            key: Arc::clone(&new_key),
            file: remaining,
            operation: "remove a security key".into(),
            salt_secret: Arc::new(SaltSecret::from_bytes(&SALT)),
            peer: Peer {
                pid: std::process::id(),
                uid: 0,
                gid: 0,
            },
            client: None,
        },
    )
    .unwrap();
    std::thread::sleep(PROMPT_SETTLE);
    assert_eq!(count(&prompt_kinds(&only_broker), "Touch"), 2);
}

#[test]
fn security_keys_are_added_only_with_the_method_of_the_key_type() {
    let single = setup(vec![soft(Config::default())]);
    let _broker = connect(&single.registry, silent());
    let key = loaded(
        create(&single.signer, &request(1, false), seed())
            .unwrap()
            .file,
    );
    assert_eq!(
        add::<Mldsa87P384Algorithm>(&single.signer, &add_request(&key))
            .unwrap_err()
            .to_string(),
        SignError::NotEncrypted.to_string()
    );
}
