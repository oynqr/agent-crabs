#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use agent_crabs::hostkey::{HostKey, plain_fingerprint};
use base64ct::{Base64, Encoding as _};

struct Directory(PathBuf);

impl Directory {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("agent-crabs-hostkey-{name}-{}", std::process::id()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const KEY_TYPES: [(&str, &[&str]); 6] = [
    ("ed25519", &["-t", "ed25519"]),
    ("p256", &["-t", "ecdsa", "-b", "256"]),
    ("p384", &["-t", "ecdsa", "-b", "384"]),
    ("p521", &["-t", "ecdsa", "-b", "521"]),
    ("rsa", &["-t", "rsa", "-b", "2048"]),
    ("rsa3072", &["-t", "rsa", "-b", "3072"]),
];

fn ssh_keygen(arguments: &[&str]) -> bool {
    Command::new("ssh-keygen")
        .args(arguments)
        .output()
        .unwrap()
        .status
        .success()
}

fn generate(directory: &Directory, name: &str, type_arguments: &[&str]) -> PathBuf {
    let path = directory.path(name);
    let mut arguments = vec!["-q", "-N", "", "-C", "", "-f", path.to_str().unwrap()];
    arguments.extend_from_slice(type_arguments);
    assert!(ssh_keygen(&arguments));
    path
}

fn blob(path: &Path) -> Vec<u8> {
    let line = fs::read_to_string(path).unwrap();
    let encoded = line.split_whitespace().nth(1).unwrap();
    Base64::decode_vec(encoded).unwrap()
}

fn certify(
    directory: &Directory,
    authority: &Path,
    host: &Path,
    name: &str,
    algorithm: Option<&str>,
) -> Option<Vec<u8>> {
    let public = directory.path(&format!("{name}.pub"));
    fs::copy(host.with_extension("pub"), &public).unwrap();
    let mut arguments = vec![
        "-q",
        "-s",
        authority.to_str().unwrap(),
        "-I",
        "host",
        "-h",
        "-n",
        "host.example",
    ];
    if let Some(algorithm) = algorithm {
        arguments.extend_from_slice(&["-t", algorithm]);
    }
    arguments.push(public.to_str().unwrap());
    ssh_keygen(&arguments).then(|| blob(&directory.path(&format!("{name}-cert.pub"))))
}

#[test]
fn openssh_host_keys_and_certificates_are_accepted() {
    let directory = Directory::new("formats");
    let keys: Vec<(&str, PathBuf)> = KEY_TYPES
        .iter()
        .map(|(name, arguments)| (*name, generate(&directory, name, arguments)))
        .collect();
    for (name, key) in &keys {
        let host_key = HostKey::parse(&blob(&key.with_extension("pub"))).unwrap();
        assert_eq!(host_key.certificate_authority(), None, "{name}");
    }
    for (authority_name, authority) in &keys {
        for (host_name, host) in &keys {
            let name = format!("{host_name}-by-{authority_name}");
            let certificate = certify(&directory, authority, host, &name, None).unwrap();
            let host_key = HostKey::parse(&certificate).unwrap_or_else(|error| {
                panic!("{name}: {error}");
            });
            assert_eq!(
                host_key.certificate_authority(),
                Some(&blob(&authority.with_extension("pub"))[..]),
                "{name}"
            );
        }
    }
}

#[test]
fn rsa_certificate_signatures_use_sha2() {
    let directory = Directory::new("rsa");
    let authority = generate(&directory, "authority", &["-t", "rsa", "-b", "2048"]);
    let host = generate(&directory, "host", &["-t", "ed25519"]);
    for algorithm in ["rsa-sha2-256", "rsa-sha2-512"] {
        let certificate = certify(&directory, &authority, &host, algorithm, Some(algorithm))
            .unwrap_or_else(|| panic!("ssh-keygen did not sign with {algorithm}"));
        assert!(HostKey::parse(&certificate).is_ok(), "{algorithm}");
    }
    let large_authority = generate(&directory, "large", &["-t", "rsa", "-b", "8704"]);
    let certificate = certify(&directory, &large_authority, &host, "large-signed", None).unwrap();
    assert!(HostKey::parse(&certificate).is_ok());
    if let Some(certificate) = certify(&directory, &authority, &host, "sha1", Some("ssh-rsa")) {
        assert!(HostKey::parse(&certificate).is_err());
    }
}

fn openssh_fingerprint(path: &Path) -> String {
    let output = Command::new("ssh-keygen")
        .args(["-l", "-E", "sha256", "-f", path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(output.status.success());
    String::from_utf8(output.stdout)
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .to_owned()
}

#[test]
fn certificates_have_the_fingerprint_of_their_plain_key() {
    let directory = Directory::new("fingerprints");
    let authority = generate(&directory, "authority", &["-t", "ed25519"]);
    for (name, arguments) in KEY_TYPES {
        let host = generate(&directory, name, arguments);
        let expected = openssh_fingerprint(&host.with_extension("pub"));
        let plain = blob(&host.with_extension("pub"));
        assert_eq!(
            HostKey::parse(&plain).unwrap().fingerprint().to_string(),
            expected,
            "{name}"
        );
        let certificate_name = format!("{name}-certified");
        let certificate = certify(&directory, &authority, &host, &certificate_name, None).unwrap();
        let certificate_path = directory.path(&format!("{certificate_name}-cert.pub"));
        assert_eq!(openssh_fingerprint(&certificate_path), expected, "{name}");
        assert_eq!(
            HostKey::parse(&certificate)
                .unwrap()
                .fingerprint()
                .to_string(),
            expected,
            "{name}"
        );
        assert_eq!(
            plain_fingerprint(&certificate).to_string(),
            expected,
            "{name}"
        );
        assert_eq!(plain_fingerprint(&plain).to_string(), expected, "{name}");
    }
}
