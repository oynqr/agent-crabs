#![forbid(unsafe_code)]

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use agent_crabs::composite::mldsa44_ed25519::Mldsa44Ed25519Seed;
use agent_crabs::composite::mldsa87_p384::{self, Mldsa87P384Secret};
use agent_crabs::composite::{self};
use agent_crabs::hostkey::{self, HostKey};
use agent_crabs::key::{self, PublicKey};
use agent_crabs::openssh_key::{self, PrivateKey};
use agent_crabs::sshsig::{self, HashAlgorithm, Signature};
use agent_crabs::wire::FormatError;

const NAMESPACE: &str = "file";
const IDENTITY: &str = "user@example.org";
const MESSAGE: &[u8] = b"message for the signature test\n";
const MLDSA87_P384_TYPE: &str = "mldsa87-p384";
const SSH_KEYGEN: &str = "ssh-keygen";
const UPSTREAM_SSH_KEYGEN: &str = "UPSTREAM_SSH_KEYGEN";
const BAD_CERTIFICATE_SIGNATURE: FormatError = FormatError("the certificate signature isn't valid");
const MLDSA87_SIGNATURE_BYTE_FROM_END: usize = 1000;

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

fn upstream_ssh_keygen() -> String {
    std::env::var(UPSTREAM_SSH_KEYGEN)
        .expect("UPSTREAM_SSH_KEYGEN must name the ssh-keygen of upstream OpenSSH")
}

fn run_ssh_keygen(program: &str, arguments: &[&str], input: &[u8]) -> Output {
    let mut child = Command::new(program)
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("ssh-keygen must run");
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

fn path_text(path: &Path) -> &str {
    path.to_str().unwrap()
}

fn generate_with_ssh_keygen(directory: &Directory, key_type: &str) -> PathBuf {
    generate_with(SSH_KEYGEN, directory, key_type, "key")
}

fn generate_with(program: &str, directory: &Directory, key_type: &str, name: &str) -> PathBuf {
    let path = directory.path(name);
    let output = run_ssh_keygen(
        program,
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

fn sign_with_seed(seed: &Mldsa44Ed25519Seed, message: &[u8]) -> Signature {
    sign_with_seed_and_hash(seed, message, HashAlgorithm::Sha512)
}

fn sign_with_seed_and_hash(
    seed: &Mldsa44Ed25519Seed,
    message: &[u8],
    hash_algorithm: HashAlgorithm,
) -> Signature {
    let signed = sshsig::signed_data_for_message(NAMESPACE, hash_algorithm, message);
    Signature {
        public_key: PublicKey::MlDsa44Ed25519(seed.public_key()),
        namespace: NAMESPACE.to_owned(),
        hash_algorithm,
        signature_blob: key::signature_blob(
            composite::mldsa44_ed25519::ALGORITHM,
            &seed.sign(&signed).unwrap()[..],
        ),
    }
}

fn openssh_verifies(
    directory: &Directory,
    public_key: &PublicKey,
    signature: &Signature,
    message: &[u8],
) -> bool {
    verifies_with(SSH_KEYGEN, directory, public_key, signature, message)
}

fn verifies_with(
    program: &str,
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
    run_ssh_keygen(
        program,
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
    signature_with(SSH_KEYGEN, directory, key_path, message, options)
}

fn signature_with(
    program: &str,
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
    let output = run_ssh_keygen(program, &arguments, b"");
    assert!(output.status.success(), "{output:?}");
    Signature::from_armored(&fs::read_to_string(directory.path("message.sig")).unwrap()).unwrap()
}

fn read_public_key(path: &Path) -> (PublicKey, String) {
    let line = fs::read_to_string(path).unwrap();
    let (key, comment) = PublicKey::from_openssh_line(&line).unwrap();
    (key, comment.to_owned())
}

fn openssh_fingerprint(path: &Path) -> String {
    fingerprint_with(SSH_KEYGEN, path)
}

fn fingerprint_with(program: &str, path: &Path) -> String {
    let output = run_ssh_keygen(program, &["-l", "-E", "sha256", "-f", path_text(path)], b"");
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
    let seed = Mldsa44Ed25519Seed::generate().unwrap();
    let public_key = PublicKey::MlDsa44Ed25519(seed.public_key());
    let signature = sign_with_seed(&seed, MESSAGE);
    assert!(openssh_verifies(
        &directory,
        &public_key,
        &signature,
        MESSAGE
    ));
    let other = Mldsa44Ed25519Seed::generate().unwrap();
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

fn sign_with_mldsa87_p384(
    secret: &Mldsa87P384Secret,
    message: &[u8],
    hash_algorithm: HashAlgorithm,
) -> Signature {
    let signed = sshsig::signed_data_for_message(NAMESPACE, hash_algorithm, message);
    Signature {
        public_key: PublicKey::MlDsa87P384(secret.public_key()),
        namespace: NAMESPACE.to_owned(),
        hash_algorithm,
        signature_blob: key::signature_blob(
            mldsa87_p384::ALGORITHM,
            &secret.sign(&signed).unwrap(),
        ),
    }
}

#[test]
fn mldsa87_p384_keys_of_ssh_keygen_are_imported_and_sign_for_openssh() {
    let program = upstream_ssh_keygen();
    let directory = Directory::new();
    let key_path = generate_with(&program, &directory, MLDSA87_P384_TYPE, "key");
    let file = openssh_key::parse(&fs::read_to_string(&key_path).unwrap()).unwrap();
    let public_path = directory.path("key.pub");
    let (public_key, comment) = read_public_key(&public_path);
    assert_eq!(file.public_key, public_key);
    assert_eq!(file.comment, IDENTITY);
    assert_eq!(comment, IDENTITY);
    let expected = fingerprint_with(&program, &public_path);
    assert!(
        expected.contains(&format!(" {} ", public_key.fingerprint())),
        "{expected}"
    );
    let PrivateKey::MlDsa87P384(secret) = file.private_key else {
        panic!("the key is not an ssh-mldsa87-p384 key");
    };
    assert_eq!(PublicKey::MlDsa87P384(secret.public_key()), public_key);
    for hash_algorithm in [HashAlgorithm::Sha512, HashAlgorithm::Sha256] {
        let signature = sign_with_mldsa87_p384(&secret, MESSAGE, hash_algorithm);
        assert!(verifies_with(
            &program,
            &directory,
            &public_key,
            &signature,
            MESSAGE
        ));
        assert!(!verifies_with(
            &program,
            &directory,
            &public_key,
            &signature,
            b"changed message\n"
        ));
    }
}

#[test]
fn openssh_verifies_mldsa87_p384_signatures_of_generated_keys() {
    let program = upstream_ssh_keygen();
    let directory = Directory::new();
    let secret = Mldsa87P384Secret::generate().unwrap();
    let public_key = PublicKey::MlDsa87P384(secret.public_key());
    let signature = sign_with_mldsa87_p384(&secret, MESSAGE, HashAlgorithm::Sha512);
    assert!(verifies_with(
        &program,
        &directory,
        &public_key,
        &signature,
        MESSAGE
    ));
    let foreign = sign_with_mldsa87_p384(
        &Mldsa87P384Secret::generate().unwrap(),
        MESSAGE,
        HashAlgorithm::Sha512,
    );
    let forged = Signature {
        public_key: public_key.clone(),
        ..foreign
    };
    assert!(!verifies_with(
        &program,
        &directory,
        &public_key,
        &forged,
        MESSAGE
    ));
}

#[test]
fn mldsa87_p384_signatures_of_openssh_verify() {
    let program = upstream_ssh_keygen();
    for (hash_algorithm, options) in [
        (HashAlgorithm::Sha512, &[][..]),
        (HashAlgorithm::Sha256, &["-O", "hashalg=sha256"][..]),
    ] {
        let directory = Directory::new();
        let key_path = generate_with(&program, &directory, MLDSA87_P384_TYPE, "key");
        let signature = signature_with(&program, &directory, &key_path, MESSAGE, options);
        assert_eq!(signature.hash_algorithm, hash_algorithm);
        let (public_key, _) = read_public_key(&directory.path("key.pub"));
        assert_eq!(signature.public_key, public_key);
        signature.verify(MESSAGE, NAMESPACE).unwrap();
        assert!(signature.verify(b"changed message\n", NAMESPACE).is_err());
        assert!(signature.verify(MESSAGE, "git").is_err());
    }
}

fn line_blob(path: &Path) -> Vec<u8> {
    use base64ct::{Base64, Encoding as _};
    let line = fs::read_to_string(path).unwrap();
    Base64::decode_vec(line.split_whitespace().nth(1).unwrap()).unwrap()
}

fn assert_signature_is_refused(blob: &[u8], position: usize) {
    let mut changed = blob.to_vec();
    changed[position] ^= 1;
    assert_eq!(
        HostKey::parse(&changed).unwrap_err(),
        BAD_CERTIFICATE_SIGNATURE
    );
    assert_eq!(
        hostkey::parse_user_certificate(&changed).unwrap_err(),
        BAD_CERTIFICATE_SIGNATURE
    );
}

#[test]
fn certificates_that_openssh_signs_with_mldsa87_p384_are_verified() {
    let program = upstream_ssh_keygen();
    let directory = Directory::new();
    generate_with(&program, &directory, MLDSA87_P384_TYPE, "key");
    let authority_path = generate_with(&program, &directory, MLDSA87_P384_TYPE, "authority");
    let authority_blob = line_blob(&directory.path("authority.pub"));
    let public_path = directory.path("key.pub");
    let (public_key, _) = read_public_key(&public_path);
    for host in [false, true] {
        let mut arguments = vec!["-q", "-s", path_text(&authority_path), "-I", "id"];
        arguments.extend_from_slice(if host {
            &["-h", "-n", "server"][..]
        } else {
            &["-n", "alice"][..]
        });
        arguments.push(path_text(&public_path));
        let output = run_ssh_keygen(&program, &arguments, b"");
        assert!(output.status.success(), "{output:?}");
        let blob = line_blob(&directory.path("key-cert.pub"));
        let certified = HostKey::parse(&blob).unwrap();
        assert_eq!(certified.fingerprint(), public_key.fingerprint());
        assert_eq!(certified.certificate_authority(), Some(&authority_blob[..]));
        if host {
            assert!(hostkey::parse_user_certificate(&blob).is_err());
        } else {
            assert_eq!(hostkey::parse_user_certificate(&blob).unwrap(), public_key);
        }
        assert_signature_is_refused(&blob, blob.len() - 1);
        assert_signature_is_refused(&blob, blob.len() - MLDSA87_SIGNATURE_BYTE_FROM_END);
    }
}
