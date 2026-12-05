use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;
use crate::agent::destination::testing::host;
use crate::agent::identities::IdentityError;
use crate::daemon::keys::{KeySource, LoadedKey, SkKey, StoredKey};
use crate::key::PublicKey;
use crate::openssh_key::{self, PrivateKey};

const SK_KEY: &str = include_str!("../../../tests/data/openssh/sshkey-ed25519_sk1");
const RSA_HOST_KEY: &str = include_str!("../../../tests/data/openssh/host-rsa.pub");

struct Directory(PathBuf);

impl Directory {
    fn new() -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "agent-crabs-configured-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn write(&self, name: &str, text: &str) {
        fs::write(self.0.join(name), text).unwrap();
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn host_line(patterns: &str, seed: u8) -> String {
    format!("{patterns} {}", host(seed).public_key().to_openssh_line(""))
        .trim_end()
        .to_owned()
}

fn sk_fingerprint() -> String {
    openssh_key::parse(SK_KEY)
        .unwrap()
        .public_key
        .fingerprint()
        .to_string()
}

#[test]
fn known_hosts_lines_are_read_like_openssh() {
    let a = host(1);
    let plain = known_host(&host_line("a.example,b.example", 1))
        .unwrap()
        .unwrap();
    assert_eq!(&*plain.patterns, "a.example,b.example");
    assert_eq!(*plain.blob, *a.blob);
    assert!(!plain.authority);
    let authority = known_host(&format!("@cert-authority {}", host_line("*.example", 1)))
        .unwrap()
        .unwrap();
    assert!(authority.authority);
    for skipped in [
        String::new(),
        "   ".to_owned(),
        "# comment".to_owned(),
        format!("@revoked {}", host_line("a.example", 1)),
        format!(
            "|1|c2FsdA==|aGFzaA== {}",
            a.public_key().to_openssh_line("")
        ),
    ] {
        assert_eq!(known_host(&skipped), None, "{skipped}");
    }
    let encoded = a.public_key().to_openssh_line("");
    let base64 = encoded.split_whitespace().nth(1).unwrap();
    let certificate = crate::agent::destination::testing::certificate(
        &a,
        &host(9),
        &crate::agent::destination::testing::CertificateFields::default(),
    );
    let certificate_line = format!(
        "a.example ssh-ed25519-cert-v01@openssh.com {}",
        Base64::encode_string(&certificate)
    );
    for bad in [
        format!("@unknown {}", host_line("a.example", 1)),
        format!("@cert-authority @revoked {}", host_line("a.example", 1)),
        "a.example".to_owned(),
        "a.example ssh-ed25519".to_owned(),
        "a.example ssh-ed25519 !!!".to_owned(),
        format!("a.example ecdsa-sha2-nistp256 {base64}"),
        certificate_line,
        "a.example ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAAQA=".to_owned(),
    ] {
        assert!(matches!(known_host(&bad), Some(Err(_))), "{bad}");
    }
}

#[test]
fn rules_give_constraints_to_their_keys() {
    let directory = Directory::new();
    let fingerprint = sk_fingerprint();
    directory.write(
        "known-hosts-a",
        &format!(
            "{}\n@cert-authority {}\n",
            host_line("a.example", 1),
            host_line("*.example", 9)
        ),
    );
    directory.write("known-hosts-b", &(host_line("B.Example", 2) + "\n"));
    directory.write(
        CONSTRAINTS_NAME,
        &format!(
            "{fingerprint} confirm\n\n{fingerprint} destination a.example\n{fingerprint} destination [a.example]>alice@b.example\n"
        ),
    );
    let mut problems = Vec::new();
    let configured = Configured::load(Some(&directory.0), &mut problems);
    assert_eq!(problems, Vec::<String>::new());
    let key = openssh_key::parse(SK_KEY).unwrap().public_key;
    let constraints = configured.constraints_for(&key.fingerprint()).unwrap();
    assert!(constraints.confirm);
    assert_eq!(constraints.expires, None);
    let destinations = constraints.destinations.unwrap();
    assert_eq!(destinations.len(), 2);
    assert!(destinations[0].from.hostname.is_none());
    assert_eq!(destinations[0].to.hostname.as_deref(), Some("a.example"));
    assert_eq!(destinations[0].to.keys.len(), 2);
    assert_eq!(*destinations[0].to.keys[0].blob, *host(1).blob);
    assert!(!destinations[0].to.keys[0].authority);
    assert_eq!(*destinations[0].to.keys[1].blob, *host(9).blob);
    assert!(destinations[0].to.keys[1].authority);
    assert_eq!(destinations[1].from.hostname.as_deref(), Some("a.example"));
    assert_eq!(destinations[1].to.user.as_deref(), Some("alice"));
    assert_eq!(destinations[1].to.hostname.as_deref(), Some("b.example"));
    assert_eq!(
        destinations[1]
            .to
            .keys
            .iter()
            .map(|key| key.blob.to_vec())
            .collect::<Vec<_>>(),
        [host(9).blob.clone(), host(2).blob.clone()]
    );
    let other = host(5).public_key().fingerprint();
    assert_eq!(
        configured.constraints_for(&other),
        Ok(KeyConstraints::default())
    );
    let used = HashSet::from([fingerprint]);
    assert_eq!(configured.unused(&used).count(), 0);
    assert_eq!(configured.unused(&HashSet::new()).count(), 1);
}

#[test]
fn a_bad_rule_hides_its_key_and_a_bad_line_hides_all_keys() {
    let directory = Directory::new();
    let fingerprint = sk_fingerprint();
    let other = host(5).public_key().fingerprint().to_string();
    directory.write("known-hosts", &(host_line("a.example", 1) + "\n"));
    for (rules, problem) in [
        (
            format!("{fingerprint} destination c.example"),
            "no key for c.example",
        ),
        (
            format!("{fingerprint} destination alice@a.example>a.example"),
            "cannot have a user",
        ),
        (format!("{fingerprint} destination alice@"), "has no host"),
        (format!("{fingerprint} lifetime 5"), "the rule is not known"),
        (
            format!("{fingerprint} destination"),
            "the rule is not known",
        ),
        (
            format!(
                "{fingerprint} destination {}",
                "u".repeat(300) + "@a.example"
            ),
            "not valid",
        ),
    ] {
        directory.write(CONSTRAINTS_NAME, &format!("{other} confirm\n{rules}\n"));
        let mut problems = Vec::new();
        let configured = Configured::load(Some(&directory.0), &mut problems);
        assert_eq!(problems.len(), 1, "{rules}: {problems:?}");
        assert!(problems[0].contains(problem), "{rules}: {problems:?}");
        let key = openssh_key::parse(SK_KEY).unwrap().public_key;
        assert!(
            configured.constraints_for(&key.fingerprint()).is_err(),
            "{rules}"
        );
        let other_key = host(5).public_key().fingerprint();
        assert!(configured.constraints_for(&other_key).unwrap().confirm);
    }
    directory.write(
        CONSTRAINTS_NAME,
        &format!("{other} confirm\nSHA256:short confirm\n"),
    );
    let mut problems = Vec::new();
    let configured = Configured::load(Some(&directory.0), &mut problems);
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(
        configured
            .constraints_for(&host(5).public_key().fingerprint())
            .is_err()
    );
}

#[test]
fn ssh_add_cannot_remove_configured_constraints() {
    let directory = Directory::new();
    let credentials = directory.0.join("credentials");
    fs::create_dir(&credentials).unwrap();
    let state = directory.0.join("state");
    fs::create_dir(&state).unwrap();
    let fingerprint = sk_fingerprint();
    fs::write(credentials.join("sk-0"), SK_KEY).unwrap();
    fs::write(
        credentials.join("known-hosts"),
        host_line("a.example", 1) + "\n",
    )
    .unwrap();
    fs::write(
        credentials.join(CONSTRAINTS_NAME),
        format!("{fingerprint} confirm\n{fingerprint} destination a.example\n"),
    )
    .unwrap();
    let (mut store, problems) = keys::load_with(Some(&credentials), &state, None);
    assert_eq!(problems, Vec::<String>::new());
    let configured = store.keys()[0].constraints.clone();
    assert!(configured.confirm);
    assert!(configured.destinations.is_some());

    let parsed = openssh_key::parse(SK_KEY).unwrap();
    let PrivateKey::SkEd25519 {
        application,
        flags,
        key_handle,
    } = parsed.private_key
    else {
        panic!("the test key is not an sk key");
    };
    let added = || LoadedKey {
        stored: StoredKey::Sk(SkKey {
            application: application.clone(),
            flags,
            key_handle: key_handle.clone(),
        }),
        public_key: parsed.public_key.clone(),
        comment: "added".into(),
        source: KeySource::Runtime,
        path: PathBuf::new(),
        constraints: KeyConstraints::default(),
    };
    store.add(added()).unwrap();
    assert_eq!(store.keys().len(), 1);
    assert_eq!(store.keys()[0].constraints, configured);
    let (loaded, _) = keys::load_with(Some(&credentials), &state, None);
    store.reload(loaded).unwrap();
    assert_eq!(store.keys()[0].constraints, configured);

    fs::write(
        credentials.join(CONSTRAINTS_NAME),
        format!("{fingerprint} destination c.example\n"),
    )
    .unwrap();
    let (store, problems) = keys::load_with(Some(&credentials), &state, None);
    assert_eq!(store.keys().len(), 0);
    assert_eq!(problems.len(), 2, "{problems:?}");
}

#[test]
fn a_reload_uses_the_new_configured_constraints() {
    let directory = Directory::new();
    let credentials = directory.0.join("credentials");
    fs::create_dir(&credentials).unwrap();
    let state = directory.0.join("state");
    fs::create_dir(&state).unwrap();
    let fingerprint = sk_fingerprint();
    fs::write(credentials.join("sk-0"), SK_KEY).unwrap();
    fs::write(
        credentials.join("known-hosts"),
        host_line("a.example", 1) + "\n",
    )
    .unwrap();
    let parsed = openssh_key::parse(SK_KEY).unwrap();
    let PrivateKey::SkEd25519 {
        application,
        flags,
        key_handle,
    } = parsed.private_key
    else {
        panic!("the test key is not an sk key");
    };
    let added = |confirm| LoadedKey {
        stored: StoredKey::Sk(SkKey {
            application: application.clone(),
            flags,
            key_handle: key_handle.clone(),
        }),
        public_key: parsed.public_key.clone(),
        comment: "added".into(),
        source: KeySource::Runtime,
        path: PathBuf::new(),
        constraints: KeyConstraints {
            confirm,
            ..KeyConstraints::default()
        },
    };
    let write_rules = |rules: &str| fs::write(credentials.join(CONSTRAINTS_NAME), rules).unwrap();
    let reload = |store: &mut keys::KeyStore| {
        let (loaded, problems) = keys::load_with(Some(&credentials), &state, None);
        assert_eq!(problems, Vec::<String>::new());
        store.reload(loaded).unwrap();
        store.keys()[0].constraints.clone()
    };

    write_rules(&format!("{fingerprint} confirm\n"));
    let (mut store, _) = keys::load_with(Some(&credentials), &state, None);
    store.add(added(false)).unwrap();
    write_rules(&format!("{fingerprint} destination a.example\n"));
    let constraints = reload(&mut store);
    assert!(!constraints.confirm);
    assert!(constraints.destinations.is_some());

    write_rules("");
    let (mut store, _) = keys::load_with(Some(&credentials), &state, None);
    store.add(added(true)).unwrap();
    write_rules(&format!("{fingerprint} destination a.example\n"));
    let constraints = reload(&mut store);
    assert!(constraints.confirm);
    assert!(constraints.destinations.is_some());
}

fn sk_parts() -> (PublicKey, SkKey) {
    let parsed = openssh_key::parse(SK_KEY).unwrap();
    let PrivateKey::SkEd25519 {
        application,
        flags,
        key_handle,
    } = parsed.private_key
    else {
        panic!("the test key is not an sk key");
    };
    (
        parsed.public_key,
        SkKey {
            application,
            flags,
            key_handle,
        },
    )
}

fn runtime_key(public_key: PublicKey, constraints: KeyConstraints) -> LoadedKey {
    LoadedKey {
        stored: StoredKey::Sk(sk_parts().1),
        public_key,
        comment: "added".into(),
        source: KeySource::Runtime,
        path: PathBuf::new(),
        constraints,
    }
}

fn sk_certificate() -> PublicKey {
    use crate::agent::destination::testing::{CertificateFields, certificate_for};
    PublicKey::from_blob(&certificate_for(
        &sk_parts().0,
        &host(9),
        &CertificateFields {
            host: false,
            ..CertificateFields::default()
        },
    ))
    .unwrap()
}

struct Setup {
    _directory: Directory,
    credentials: PathBuf,
    state: PathBuf,
}

impl Setup {
    fn new(with_key: bool) -> Self {
        let directory = Directory::new();
        let credentials = directory.0.join("credentials");
        fs::create_dir(&credentials).unwrap();
        let state = directory.0.join("state");
        fs::create_dir(&state).unwrap();
        if with_key {
            fs::write(credentials.join("sk-0"), SK_KEY).unwrap();
        }
        fs::write(
            credentials.join("known-hosts"),
            host_line("a.example", 1) + "\n",
        )
        .unwrap();
        Self {
            _directory: directory,
            credentials,
            state,
        }
    }

    fn rules(&self, rules: &str) {
        fs::write(self.credentials.join(CONSTRAINTS_NAME), rules).unwrap();
    }

    fn load(&self) -> (keys::KeyStore, Vec<String>) {
        keys::load_with(Some(&self.credentials), &self.state, None)
    }
}

fn confirm() -> KeyConstraints {
    KeyConstraints {
        confirm: true,
        ..KeyConstraints::default()
    }
}

#[test]
fn ssh_add_of_a_certificate_keeps_the_configured_constraints() {
    let setup = Setup::new(true);
    let fingerprint = sk_fingerprint();
    setup.rules(&format!(
        "{fingerprint} confirm\n{fingerprint} destination a.example\n"
    ));
    let (mut store, problems) = setup.load();
    assert_eq!(problems, Vec::<String>::new());
    let certificate = sk_certificate();
    store
        .add(runtime_key(certificate.clone(), KeyConstraints::default()))
        .unwrap();
    let added = store
        .keys()
        .iter()
        .find(|key| key.public_key == certificate)
        .unwrap();
    assert!(added.constraints.confirm);
    assert!(added.constraints.destinations.is_some());
    let (loaded, _) = setup.load();
    store.reload(loaded).unwrap();
    let reloaded = store
        .keys()
        .iter()
        .find(|key| key.public_key == certificate)
        .unwrap();
    assert!(reloaded.constraints.confirm);
    assert!(reloaded.constraints.destinations.is_some());
}

#[test]
fn certificate_files_of_configured_keys_take_their_constraints() {
    let setup = Setup::new(true);
    let fingerprint = sk_fingerprint();
    setup.rules(&format!("{fingerprint} confirm\n"));
    fs::write(
        setup.credentials.join("sk-0-cert.pub"),
        sk_certificate().to_openssh_line("certified"),
    )
    .unwrap();
    let (store, problems) = setup.load();
    assert_eq!(problems, Vec::<String>::new());
    assert_eq!(store.keys().len(), 2);
    assert!(store.keys().iter().all(|key| key.constraints.confirm));
}

#[test]
fn ssh_add_refuses_keys_with_bad_or_conflicting_configured_constraints() {
    let fingerprint = sk_fingerprint();
    let (public_key, _) = sk_parts();

    let setup = Setup::new(true);
    setup.rules(&format!("{fingerprint} destination c.example\n"));
    let (mut store, _) = setup.load();
    assert_eq!(store.keys().len(), 0);
    for key in [public_key.clone(), sk_certificate()] {
        assert_eq!(
            store.add(runtime_key(key, KeyConstraints::default())),
            Err(IdentityError::ConfiguredConstraintsInvalid)
        );
    }

    setup.rules("not a fingerprint\n");
    let (mut store, _) = setup.load();
    assert_eq!(
        store.add(runtime_key(public_key.clone(), KeyConstraints::default())),
        Err(IdentityError::ConfiguredConstraintsInvalid)
    );

    setup.rules(&format!("{fingerprint} destination a.example\n"));
    let (mut store, _) = setup.load();
    let (other, _) = setup.load();
    let destinations = other.keys()[0].constraints.destinations.clone();
    assert_eq!(
        store.add(runtime_key(
            public_key.clone(),
            KeyConstraints {
                destinations,
                ..KeyConstraints::default()
            }
        )),
        Err(IdentityError::ConfiguredDestinations)
    );

    let without_key = Setup::new(false);
    without_key.rules(&format!("{fingerprint} confirm\n"));
    let (mut store, problems) = without_key.load();
    assert_eq!(problems.len(), 1, "{problems:?}");
    store
        .add(runtime_key(public_key, KeyConstraints::default()))
        .unwrap();
    assert!(store.keys()[0].constraints.confirm);
}

#[test]
fn a_reload_keeps_the_ssh_add_constraints_apart_from_the_configured_ones() {
    let fingerprint = sk_fingerprint();
    let (public_key, _) = sk_parts();
    let setup = Setup::new(true);
    let reload = |store: &mut keys::KeyStore| {
        let (loaded, problems) = setup.load();
        assert_eq!(problems, Vec::<String>::new());
        store.reload(loaded).unwrap();
        store.keys()[0].constraints.clone()
    };

    setup.rules(&format!("{fingerprint} confirm\n"));
    let (mut store, _) = setup.load();
    store
        .add(runtime_key(public_key.clone(), confirm()))
        .unwrap();
    setup.rules("");
    assert!(reload(&mut store).confirm);

    setup.rules(&format!("{fingerprint} destination a.example\n"));
    let (mut store, _) = setup.load();
    store
        .add(runtime_key(public_key.clone(), confirm()))
        .unwrap();
    setup.rules("");
    let constraints = reload(&mut store);
    assert!(constraints.confirm);
    assert!(constraints.destinations.is_none());

    setup.rules(&format!("{fingerprint} confirm\n"));
    let (mut store, _) = setup.load();
    let expires = std::time::Instant::now() + std::time::Duration::from_secs(3600);
    store
        .add(runtime_key(
            public_key.clone(),
            KeyConstraints {
                expires: Some(expires),
                ..KeyConstraints::default()
            },
        ))
        .unwrap();
    assert_eq!(store.keys()[0].constraints.expires, Some(expires));
    assert!(store.keys()[0].constraints.confirm);
    setup.rules(&format!("{fingerprint} destination A.Example\n"));
    let constraints = reload(&mut store);
    assert_eq!(constraints.expires, Some(expires));
    assert!(!constraints.confirm);
    assert!(constraints.destinations.is_some());

    setup.rules(&format!("{fingerprint} confirm\n"));
    let (mut store, _) = setup.load();
    setup.rules(&format!("{fingerprint} destination a.example\n"));
    reload(&mut store);
    store
        .add(runtime_key(public_key, KeyConstraints::default()))
        .unwrap();
    assert!(store.keys()[0].constraints.destinations.is_some());
    assert!(!store.keys()[0].constraints.confirm);
}

#[test]
fn comments_and_odd_known_hosts_lines_are_handled_like_openssh() {
    let directory = Directory::new();
    let fingerprint = sk_fingerprint();
    directory.write("known-hosts", &(host_line("a.example", 1) + "\n"));
    directory.write(
        CONSTRAINTS_NAME,
        &format!("# keys of the agent\n  # more\n{fingerprint} confirm\n"),
    );
    let mut problems = Vec::new();
    let configured = Configured::load(Some(&directory.0), &mut problems);
    assert_eq!(problems, Vec::<String>::new());
    assert!(
        configured
            .constraints_for(&sk_parts().0.fingerprint())
            .unwrap()
            .confirm
    );

    directory.write(
        CONSTRAINTS_NAME,
        &format!("{fingerprint} destination @a.example>a.example\n"),
    );
    let mut problems = Vec::new();
    let configured = Configured::load(Some(&directory.0), &mut problems);
    assert!(problems[0].contains("cannot have a user"), "{problems:?}");
    assert!(
        configured
            .constraints_for(&sk_parts().0.fingerprint())
            .is_err()
    );

    assert!(matches!(
        known_host("@cert-authority a.example ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAAQA="),
        Some(Err(_))
    ));
}

fn destinations_of_a_example(setup: &Setup) -> KeyConstraints {
    let fingerprint = sk_fingerprint();
    setup.rules(&format!("{fingerprint} destination a.example\n"));
    let (store, _) = setup.load();
    let constraints = store.keys()[0].constraints.clone();
    setup.rules("");
    constraints
}

fn reload(setup: &Setup, store: &mut keys::KeyStore) {
    let (loaded, _) = setup.load();
    store.reload(loaded).unwrap();
}

#[test]
fn a_reload_does_not_mix_configured_and_ssh_add_destinations() {
    let fingerprint = sk_fingerprint();
    let (public_key, _) = sk_parts();
    let destinations = destinations_of_a_example(&Setup::new(true));
    let configured = format!("{fingerprint} destination a.example\n");

    let runtime = Setup::new(false);
    runtime.rules("");
    let (mut store, _) = runtime.load();
    store
        .add(runtime_key(public_key.clone(), destinations.clone()))
        .unwrap();
    runtime.rules(&configured);
    reload(&runtime, &mut store);
    assert_eq!(store.keys().len(), 0);

    let declared = Setup::new(true);
    declared.rules("");
    let (mut store, _) = declared.load();
    store
        .add(runtime_key(public_key.clone(), destinations))
        .unwrap();
    declared.rules(&configured);
    reload(&declared, &mut store);
    assert_eq!(store.keys().len(), 0);
    reload(&declared, &mut store);
    assert_eq!(store.keys().len(), 0);
    store
        .add(runtime_key(public_key, KeyConstraints::default()))
        .unwrap();
    assert!(store.keys()[0].constraints.destinations.is_some());
    assert_eq!(store.keys()[0].source, KeySource::Declared);
}

#[test]
fn a_certificate_file_keeps_the_ssh_add_constraints_of_the_certificate() {
    let setup = Setup::new(true);
    setup.rules("");
    let (mut store, _) = setup.load();
    let certificate = sk_certificate();
    let expires = std::time::Instant::now() + std::time::Duration::from_secs(3600);
    store
        .add(runtime_key(
            certificate.clone(),
            KeyConstraints {
                expires: Some(expires),
                ..confirm()
            },
        ))
        .unwrap();
    fs::write(
        setup.credentials.join("sk-0-cert.pub"),
        certificate.to_openssh_line("certified"),
    )
    .unwrap();
    reload(&setup, &mut store);
    let (key, hidden) = store
        .entries()
        .find(|(key, _)| key.public_key == certificate)
        .unwrap();
    assert_eq!(key.source, KeySource::Declared);
    assert!(!hidden);
    assert!(key.constraints.confirm);
    assert_eq!(key.constraints.expires, Some(expires));
    assert_eq!(store.entries().count(), 2);
}

#[test]
fn removed_keys_stay_removed_after_a_bad_configuration() {
    let fingerprint = sk_fingerprint();
    let (public_key, _) = sk_parts();
    let blob = public_key.to_blob();
    let bad = format!("{fingerprint} destination c.example\n");
    let check = |remove: &dyn Fn(&mut keys::KeyStore)| {
        let setup = Setup::new(true);
        setup.rules("");
        let (mut store, _) = setup.load();
        assert_eq!(store.keys().len(), 1);
        remove(&mut store);
        assert_eq!(store.keys().len(), 0);
        setup.rules(&bad);
        reload(&setup, &mut store);
        setup.rules("");
        reload(&setup, &mut store);
        assert_eq!(store.keys().len(), 0);
        store
            .add(runtime_key(public_key.clone(), KeyConstraints::default()))
            .unwrap();
        assert_eq!(store.keys().len(), 1);
        reload(&setup, &mut store);
        assert_eq!(store.keys().len(), 1);
    };
    check(&|store| assert!(store.remove(&blob)));
    check(&keys::KeyStore::remove_all);
    check(&|store| {
        let now = std::time::Instant::now();
        store
            .add(runtime_key(
                public_key.clone(),
                KeyConstraints {
                    expires: Some(now),
                    ..KeyConstraints::default()
                },
            ))
            .unwrap();
        store.expire(now);
    });
}

#[test]
fn keys_from_ssh_add_follow_the_configuration() {
    let fingerprint = sk_fingerprint();
    let (public_key, _) = sk_parts();
    let setup = Setup::new(false);
    setup.rules(&format!("{fingerprint} confirm\n"));
    let (mut store, _) = setup.load();
    for _ in 0..2 {
        store
            .add(runtime_key(public_key.clone(), KeyConstraints::default()))
            .unwrap();
        assert!(store.keys()[0].constraints.confirm);
    }

    setup.rules("");
    let (mut store, _) = setup.load();
    store
        .add(runtime_key(public_key.clone(), KeyConstraints::default()))
        .unwrap();
    assert!(!store.keys()[0].constraints.confirm);
    setup.rules(&format!("{fingerprint} confirm\n"));
    reload(&setup, &mut store);
    assert!(store.keys()[0].constraints.confirm);

    for bad in [
        format!("{fingerprint} destination c.example\n"),
        "not a fingerprint\n".to_owned(),
    ] {
        setup.rules("");
        let (mut store, _) = setup.load();
        store
            .add(runtime_key(public_key.clone(), KeyConstraints::default()))
            .unwrap();
        setup.rules(&bad);
        reload(&setup, &mut store);
        assert_eq!(store.keys().len(), 0, "{bad}");
    }
}

#[test]
fn rsa_signature_labels_name_rsa_host_keys() {
    let (_, encoded) = RSA_HOST_KEY.trim().split_once(' ').unwrap();
    for label in ["ssh-rsa", "rsa-sha2-256", "rsa-sha2-512"] {
        let host = known_host(&format!("r.example {label} {encoded}"))
            .unwrap()
            .unwrap();
        assert_eq!(&*host.patterns, "r.example", "{label}");
    }
    assert!(matches!(
        known_host(&format!("r.example ssh-ed25519 {encoded}")),
        Some(Err(_))
    ));
}

#[test]
fn the_first_hop_of_a_rule_names_a_host() {
    let directory = Directory::new();
    let fingerprint = sk_fingerprint();
    directory.write(
        "known-hosts",
        &format!(
            "{}\n{}\n",
            host_line("x.example", 1),
            host_line("y.example", 2)
        ),
    );
    directory.write(
        CONSTRAINTS_NAME,
        &format!("{fingerprint} destination x.example>y.example\n"),
    );
    let mut problems = Vec::new();
    let configured = Configured::load(Some(&directory.0), &mut problems);
    assert_eq!(problems, Vec::<String>::new());
    assert!(
        configured
            .constraints_for(&sk_parts().0.fingerprint())
            .unwrap()
            .destinations
            .is_some()
    );
}
