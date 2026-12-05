use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;
use crate::agent::destination::testing::host;
use crate::daemon::keys::{KeySource, LoadedKey, SkKey, StoredKey};
use crate::openssh_key::{self, PrivateKey};

const SK_KEY: &str = include_str!("../../../tests/data/openssh/sshkey-ed25519_sk1");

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
