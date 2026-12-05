#![forbid(unsafe_code)]

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use agent_crabs::composite::{self, CompositeSeed};
use agent_crabs::key::{self, PublicKey};
use agent_crabs::openssh_key::{self, PrivateKey};
use agent_crabs::sshsig::{self, HashAlgorithm, Signature};

const NAMESPACE: &str = "file";
const IDENTITY: &str = "user@example.org";
const MESSAGE: &[u8] = b"message for the signature test\n";

struct Directory(PathBuf);

impl Directory {
    fn new() -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "agent-crabs-openssh-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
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

fn ssh_keygen(arguments: &[&str], input: &[u8]) -> Output {
    let mut child = Command::new("ssh-keygen")
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("ssh-keygen must be in PATH");
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

fn path_text(path: &Path) -> &str {
    path.to_str().unwrap()
}

fn generate_with_ssh_keygen(directory: &Directory, key_type: &str) -> PathBuf {
    let path = directory.path("key");
    let output = ssh_keygen(
        &[
            "-q",
            "-t",
            key_type,
            "-N",
            "",
            "-C",
            IDENTITY,
            "-f",
            path_text(&path),
        ],
        b"",
    );
    assert!(output.status.success(), "{output:?}");
    path
}

fn sign_with_seed(seed: &CompositeSeed, message: &[u8]) -> Signature {
    sign_with_seed_and_hash(seed, message, HashAlgorithm::Sha512)
}

fn sign_with_seed_and_hash(
    seed: &CompositeSeed,
    message: &[u8],
    hash_algorithm: HashAlgorithm,
) -> Signature {
    let signed = sshsig::signed_data_for_message(NAMESPACE, hash_algorithm, message);
    Signature {
        public_key: PublicKey::MlDsa44Ed25519(seed.public_key()),
        namespace: NAMESPACE.to_owned(),
        hash_algorithm,
        signature_blob: key::signature_blob(composite::ALGORITHM, &seed.sign(&signed).unwrap()[..]),
    }
}

fn openssh_verifies(
    directory: &Directory,
    public_key: &PublicKey,
    signature: &Signature,
    message: &[u8],
) -> bool {
    let allowed_signers = directory.path("allowed_signers");
    fs::write(
        &allowed_signers,
        format!("{IDENTITY} {}\n", public_key.to_openssh_line("")),
    )
    .unwrap();
    let signature_path = directory.path("message.sig");
    fs::write(&signature_path, signature.to_armored()).unwrap();
    ssh_keygen(
        &[
            "-Y",
            "verify",
            "-f",
            path_text(&allowed_signers),
            "-I",
            IDENTITY,
            "-n",
            NAMESPACE,
            "-s",
            path_text(&signature_path),
        ],
        message,
    )
    .status
    .success()
}

fn openssh_signature(directory: &Directory, key_path: &Path, message: &[u8]) -> Signature {
    openssh_signature_with_options(directory, key_path, message, &[])
}

fn openssh_signature_with_options(
    directory: &Directory,
    key_path: &Path,
    message: &[u8],
    options: &[&str],
) -> Signature {
    let message_path = directory.path("message");
    fs::write(&message_path, message).unwrap();
    let mut arguments = vec!["-Y", "sign", "-f", path_text(key_path), "-n", NAMESPACE];
    arguments.extend_from_slice(options);
    arguments.push(path_text(&message_path));
    let output = ssh_keygen(&arguments, b"");
    assert!(output.status.success(), "{output:?}");
    Signature::from_armored(&fs::read_to_string(directory.path("message.sig")).unwrap()).unwrap()
}

fn read_public_key(path: &Path) -> (PublicKey, String) {
    let line = fs::read_to_string(path).unwrap();
    let (key, comment) = PublicKey::from_openssh_line(&line).unwrap();
    (key, comment.to_owned())
}

fn openssh_fingerprint(path: &Path) -> String {
    let output = ssh_keygen(&["-l", "-E", "sha256", "-f", path_text(path)], b"");
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn composite_key_from_ssh_keygen_is_imported() {
    let directory = Directory::new();
    let key_path = generate_with_ssh_keygen(&directory, "mldsa44-ed25519");
    let file = openssh_key::parse(&fs::read_to_string(&key_path).unwrap()).unwrap();
    let (public_key, comment) = read_public_key(&directory.path("key.pub"));
    assert_eq!(file.public_key, public_key);
    assert_eq!(file.comment, IDENTITY);
    assert_eq!(comment, IDENTITY);
    let PrivateKey::MlDsa44Ed25519(seed) = file.private_key else {
        panic!("the key is not a composite key");
    };
    assert_eq!(PublicKey::MlDsa44Ed25519(seed.public_key()), public_key);
}

#[test]
fn fingerprints_agree_with_ssh_keygen() {
    for key_type in ["mldsa44-ed25519", "ed25519"] {
        let directory = Directory::new();
        let key_path = generate_with_ssh_keygen(&directory, key_type);
        let public_path = directory.path("key.pub");
        let (public_key, _) = read_public_key(&public_path);
        let expected = openssh_fingerprint(&public_path);
        assert!(
            expected.contains(&format!(" {} ", public_key.fingerprint())),
            "{key_type}: {expected}"
        );
        assert!(key_path.exists());
    }
}

#[test]
fn sk_fingerprint_agrees_with_ssh_keygen() {
    let directory = Directory::new();
    let public_key = PublicKey::SkEd25519 {
        key: ed25519_dalek::SigningKey::from_bytes(&[9; 32])
            .verifying_key()
            .to_bytes(),
        application: "ssh:".into(),
    };
    let public_path = directory.path("sk.pub");
    fs::write(&public_path, public_key.to_openssh_line(IDENTITY) + "\n").unwrap();
    let expected = openssh_fingerprint(&public_path);
    assert!(
        expected.contains(&format!(" {} ", public_key.fingerprint())),
        "{expected}"
    );
}

#[test]
fn openssh_verifies_signatures_of_imported_keys() {
    let directory = Directory::new();
    let key_path = generate_with_ssh_keygen(&directory, "mldsa44-ed25519");
    let file = openssh_key::parse(&fs::read_to_string(&key_path).unwrap()).unwrap();
    let PrivateKey::MlDsa44Ed25519(seed) = file.private_key else {
        panic!("the key is not a composite key");
    };
    let signature = sign_with_seed(&seed, MESSAGE);
    assert!(openssh_verifies(
        &directory,
        &file.public_key,
        &signature,
        MESSAGE
    ));
    assert!(!openssh_verifies(
        &directory,
        &file.public_key,
        &signature,
        b"changed message\n"
    ));
}

#[test]
fn openssh_verifies_signatures_of_generated_keys() {
    let directory = Directory::new();
    let seed = CompositeSeed::generate().unwrap();
    let public_key = PublicKey::MlDsa44Ed25519(seed.public_key());
    let signature = sign_with_seed(&seed, MESSAGE);
    assert!(openssh_verifies(
        &directory,
        &public_key,
        &signature,
        MESSAGE
    ));
    let other = CompositeSeed::generate().unwrap();
    let foreign = sign_with_seed(&other, MESSAGE);
    let forged = Signature {
        public_key: public_key.clone(),
        ..foreign
    };
    assert!(!openssh_verifies(&directory, &public_key, &forged, MESSAGE));
}

#[test]
fn signatures_of_openssh_verify() {
    for key_type in ["mldsa44-ed25519", "ed25519"] {
        let directory = Directory::new();
        let key_path = generate_with_ssh_keygen(&directory, key_type);
        let signature = openssh_signature(&directory, &key_path, MESSAGE);
        let (public_key, _) = read_public_key(&directory.path("key.pub"));
        assert_eq!(signature.public_key, public_key);
        signature.verify(MESSAGE, NAMESPACE).unwrap();
        assert!(signature.verify(b"changed message\n", NAMESPACE).is_err());
        assert!(signature.verify(MESSAGE, "git").is_err());
    }
}

#[test]
fn sha256_signatures_interoperate() {
    let directory = Directory::new();
    let key_path = generate_with_ssh_keygen(&directory, "mldsa44-ed25519");
    let signature =
        openssh_signature_with_options(&directory, &key_path, MESSAGE, &["-O", "hashalg=sha256"]);
    assert_eq!(signature.hash_algorithm, HashAlgorithm::Sha256);
    signature.verify(MESSAGE, NAMESPACE).unwrap();
    let file = openssh_key::parse(&fs::read_to_string(&key_path).unwrap()).unwrap();
    let PrivateKey::MlDsa44Ed25519(seed) = file.private_key else {
        panic!("the key is not a composite key");
    };
    let own = sign_with_seed_and_hash(&seed, MESSAGE, HashAlgorithm::Sha256);
    assert!(openssh_verifies(
        &directory,
        &file.public_key,
        &own,
        MESSAGE
    ));
    assert!(!openssh_verifies(
        &directory,
        &file.public_key,
        &own,
        b"changed message\n"
    ));
}
