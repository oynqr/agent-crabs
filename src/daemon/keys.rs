use std::collections::HashSet;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{self, Read as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::Instant;

use super::configured::Configured;
use super::lock::AgentLock;
use super::manage::EXPORTS_DIRECTORY;
use crate::agent::destination::Destination;
use crate::agent::identities::IdentitiesBuilder;
use crate::agent::{Identities, IdentityError};
use crate::key::{Fingerprint, PublicKey};
use crate::keyfile::{
    AnyKeyFile, CompositeAlgorithm, KeyFile, KeyFileOf, Mldsa44Ed25519Algorithm,
    Mldsa87P384Algorithm, Mldsa87P384KeyFile, SALT_SECRET_ID_LENGTH, Wrap,
};
use crate::openssh_key::{self, PrivateKey};
use crate::storage::{end_with_period, lowercase_first, reason};

pub(crate) const MAXIMUM_KEY_FILE_LENGTH: u64 = 64 * 1024;
pub(crate) const KEYS_DIRECTORY: &str = "keys";
pub(crate) const KEY_SUFFIX: &str = ".key";
pub(crate) const CERTIFICATE_FILE_SUFFIX: &str = "-cert.pub";
pub(crate) const NOT_A_CERTIFICATE_OF_THE_KEY: &str =
    "The file isn't a user certificate of the key.";
pub(crate) const DECLARED_KEY_PREFIX: &str = "key-";
pub(crate) const DECLARED_SK_KEY_PREFIX: &str = "sk-";
pub(crate) const MISSING_SALT_SECRET: &str =
    "The salt secret is missing. Import its backup with \"agent-crabs salt-secret import\".";
const HIDDEN_PREFIX: char = '.';

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySource {
    Declared,
    State,
    Runtime,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyConstraints {
    pub confirm: bool,
    pub(crate) expires: Option<Instant>,
    pub destinations: Option<Arc<[Destination]>>,
}

impl KeyConstraints {
    fn has_expired(&self, now: Instant) -> bool {
        self.expires.is_some_and(|expires| now >= expires)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkKey {
    pub application: Box<str>,
    pub flags: u8,
    pub key_handle: Box<[u8]>,
}

#[derive(Debug, Clone)]
pub enum StoredKey {
    MlDsa44Ed25519(Box<KeyFile>),
    MlDsa87P384(Box<Mldsa87P384KeyFile>),
    Sk(SkKey),
}

impl StoredKey {
    pub(crate) const fn is_composite(&self) -> bool {
        matches!(self, Self::MlDsa44Ed25519(_) | Self::MlDsa87P384(_))
    }

    pub fn wraps(&self) -> &[Wrap] {
        match self {
            Self::MlDsa44Ed25519(file) => file.wraps(),
            Self::MlDsa87P384(file) => file.wraps(),
            Self::Sk(_) => &[],
        }
    }

    pub fn key_file(&self) -> Option<AnyKeyFile> {
        match self {
            Self::MlDsa44Ed25519(file) => Some(AnyKeyFile::from((**file).clone())),
            Self::MlDsa87P384(file) => Some(AnyKeyFile::from((**file).clone())),
            Self::Sk(_) => None,
        }
    }
}

pub trait StoredAlgorithm: CompositeAlgorithm + Clone + Sized {
    fn stored_file(stored: &StoredKey) -> Option<&KeyFileOf<Self>>;
}

impl StoredAlgorithm for Mldsa44Ed25519Algorithm {
    fn stored_file(stored: &StoredKey) -> Option<&KeyFile> {
        match stored {
            StoredKey::MlDsa44Ed25519(file) => Some(file),
            StoredKey::MlDsa87P384(_) | StoredKey::Sk(_) => None,
        }
    }
}

impl StoredAlgorithm for Mldsa87P384Algorithm {
    fn stored_file(stored: &StoredKey) -> Option<&Mldsa87P384KeyFile> {
        match stored {
            StoredKey::MlDsa87P384(file) => Some(file),
            StoredKey::MlDsa44Ed25519(_) | StoredKey::Sk(_) => None,
        }
    }
}

impl From<AnyKeyFile> for StoredKey {
    fn from(file: AnyKeyFile) -> Self {
        match file {
            AnyKeyFile::MlDsa44Ed25519(file) => Self::MlDsa44Ed25519(Box::new(file)),
            AnyKeyFile::MlDsa87P384(file) => Self::MlDsa87P384(Box::new(file)),
        }
    }
}

#[derive(Debug)]
pub struct LoadedKey {
    pub stored: StoredKey,
    pub public_key: PublicKey,
    pub comment: String,
    pub source: KeySource,
    pub path: PathBuf,
    pub constraints: KeyConstraints,
}

#[derive(Debug, Clone)]
struct Entry {
    key: Arc<LoadedKey>,
    hidden: bool,
    added: KeyConstraints,
}

impl Entry {
    fn loaded(key: Arc<LoadedKey>) -> Self {
        Self {
            key,
            hidden: false,
            added: KeyConstraints::default(),
        }
    }
}

pub struct KeyState {
    keys: RwLock<KeyStore>,
    pub(crate) lock: AgentLock,
}

impl KeyState {
    pub fn new(keys: KeyStore) -> Self {
        Self {
            keys: RwLock::new(keys),
            lock: AgentLock::default(),
        }
    }

    pub(crate) fn read(&self) -> RwLockReadGuard<'_, KeyStore> {
        let now = Instant::now();
        let store = self.keys.read().unwrap_or_else(PoisonError::into_inner);
        if !store.needs_expiry(now) {
            return store;
        }
        drop(store);
        self.write().expire(now);
        self.keys.read().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn write(&self) -> RwLockWriteGuard<'_, KeyStore> {
        self.keys.write().unwrap_or_else(PoisonError::into_inner)
    }
}

#[derive(Debug, Default)]
pub struct KeyStore {
    entries: Vec<Entry>,
    visible: Vec<Arc<LoadedKey>>,
    identities: Identities,
    next_expiry: Option<Instant>,
    configured: Arc<Configured>,
    removed: HashSet<Vec<u8>>,
}

impl KeyStore {
    pub fn push(&mut self, key: LoadedKey) -> Result<(), IdentityError> {
        self.identities.push(key.public_key.clone(), &key.comment)?;
        let key = Arc::new(key);
        self.visible.push(Arc::clone(&key));
        self.entries.push(Entry::loaded(key));
        self.next_expiry = next_expiry(&self.entries);
        Ok(())
    }

    pub fn identities(&self) -> &Identities {
        &self.identities
    }

    pub fn answer(&self) -> Arc<[u8]> {
        self.identities.shared_answer()
    }

    pub(crate) fn has_destinations(&self) -> bool {
        self.visible
            .iter()
            .any(|key| key.constraints.destinations.is_some())
    }

    pub(crate) fn answer_where(&self, keep: impl Fn(&LoadedKey) -> bool) -> Arc<[u8]> {
        Identities::from_keys(
            self.visible
                .iter()
                .filter(|key| keep(key))
                .map(|key| (key.public_key.clone(), key.comment.as_str())),
        )
        .expect("a part of the listed keys can be listed")
        .shared_answer()
    }

    pub fn find(&self, blob: &[u8]) -> Option<&Arc<LoadedKey>> {
        self.identities
            .position(blob)
            .and_then(|index| self.visible.get(index))
    }

    pub fn keys(&self) -> &[Arc<LoadedKey>] {
        &self.visible
    }

    pub(crate) fn needs_expiry(&self, now: Instant) -> bool {
        self.next_expiry.is_some_and(|expiry| now >= expiry)
    }

    pub(crate) fn expire(&mut self, now: Instant) {
        if self.needs_expiry(now) {
            let removed = &mut self.removed;
            self.entries.retain_mut(|entry| {
                if !entry.key.constraints.has_expired(now) {
                    return true;
                }
                entry.hidden = true;
                if entry.key.source == KeySource::Runtime {
                    return false;
                }
                removed.insert(entry.key.public_key.to_blob());
                true
            });
            self.rebuild();
        }
    }

    pub fn add(&mut self, key: LoadedKey) -> Result<(), IdentityError> {
        let blob = key.public_key.to_blob();
        let added = key.constraints.clone();
        let constraints = self
            .configured
            .for_added(&key.public_key.fingerprint(), added.clone())?;
        let existing = self
            .entries
            .iter()
            .position(|entry| entry.key.public_key.to_blob() == blob);
        let mut entries = self.entries.clone();
        let key = match existing {
            Some(index) if !matches!(entries[index].key.stored, StoredKey::Sk(_)) => {
                return Err(IdentityError::Duplicate);
            }
            Some(index) => {
                let kept = &entries[index].key;
                match (&kept.stored, kept.source) {
                    (StoredKey::Sk(stored), KeySource::Declared | KeySource::State) => LoadedKey {
                        stored: StoredKey::Sk(stored.clone()),
                        public_key: kept.public_key.clone(),
                        comment: kept.comment.clone(),
                        source: kept.source,
                        path: kept.path.clone(),
                        constraints,
                    },
                    _ => LoadedKey { constraints, ..key },
                }
            }
            None => LoadedKey { constraints, ..key },
        };
        let entry = Entry {
            key: Arc::new(key),
            hidden: false,
            added,
        };
        match existing {
            Some(index) => entries[index] = entry,
            None => entries.push(entry),
        }
        let (visible, identities) = list(&entries)?;
        self.entries = entries;
        self.visible = visible;
        self.identities = identities;
        self.next_expiry = next_expiry(&self.entries);
        self.removed.remove(&blob);
        Ok(())
    }

    pub(crate) fn remove(&mut self, blob: &[u8]) -> bool {
        let Some(key) = self.find(blob).map(Arc::clone) else {
            return false;
        };
        if key.source == KeySource::Runtime {
            self.entries.retain(|entry| !Arc::ptr_eq(&entry.key, &key));
        } else {
            for entry in &mut self.entries {
                if Arc::ptr_eq(&entry.key, &key) {
                    entry.hidden = true;
                }
            }
            self.removed.insert(blob.to_vec());
        }
        self.rebuild();
        true
    }

    pub fn entries(&self) -> impl Iterator<Item = (&Arc<LoadedKey>, bool)> {
        self.entries.iter().map(|entry| (&entry.key, entry.hidden))
    }

    pub(crate) fn reload(&mut self, loaded: Self) -> Result<(), IdentityError> {
        let configured = &loaded.configured;
        let mut entries = Vec::with_capacity(loaded.entries.len());
        for entry in loaded.entries {
            let blob = entry.key.public_key.to_blob();
            let added = self
                .entries
                .iter()
                .find(|old| old.key.public_key.to_blob() == blob)
                .map_or_else(KeyConstraints::default, |old| old.added.clone());
            let fingerprint = entry.key.public_key.fingerprint();
            let entry = if let Ok(constraints) = configured.for_added(&fingerprint, added.clone()) {
                Entry {
                    hidden: self.removed.contains(&blob),
                    key: with_constraints(entry.key, constraints),
                    added,
                }
            } else {
                self.removed.insert(blob);
                Entry {
                    hidden: true,
                    key: with_constraints(
                        entry.key,
                        configured.merged(&fingerprint, KeyConstraints::default()),
                    ),
                    added: KeyConstraints::default(),
                }
            };
            entries.push(entry);
        }
        for entry in &self.entries {
            let blob = entry.key.public_key.to_blob();
            if entry.key.source != KeySource::Runtime
                || entries
                    .iter()
                    .any(|kept| kept.key.public_key.to_blob() == blob)
            {
                continue;
            }
            if let Ok(constraints) =
                configured.for_added(&entry.key.public_key.fingerprint(), entry.added.clone())
            {
                entries.push(Entry {
                    key: with_constraints(Arc::clone(&entry.key), constraints),
                    hidden: entry.hidden,
                    added: entry.added.clone(),
                });
            }
        }
        let (visible, identities) = list(&entries)?;
        self.entries = entries;
        self.visible = visible;
        self.identities = identities;
        self.next_expiry = next_expiry(&self.entries);
        self.configured = loaded.configured;
        Ok(())
    }

    pub(crate) fn remove_all(&mut self) {
        self.entries
            .retain(|entry| entry.key.source != KeySource::Runtime);
        for entry in &mut self.entries {
            entry.hidden = true;
            self.removed.insert(entry.key.public_key.to_blob());
        }
        self.rebuild();
    }

    fn rebuild(&mut self) {
        let (visible, identities) =
            list(&self.entries).expect("a subset of listed keys can be listed");
        self.visible = visible;
        self.identities = identities;
        self.next_expiry = next_expiry(&self.entries);
    }
}

fn list(entries: &[Entry]) -> Result<(Vec<Arc<LoadedKey>>, Identities), IdentityError> {
    let visible: Vec<Arc<LoadedKey>> = entries
        .iter()
        .filter(|entry| !entry.hidden)
        .map(|entry| Arc::clone(&entry.key))
        .collect();
    let identities = Identities::from_keys(
        visible
            .iter()
            .map(|key| (key.public_key.clone(), key.comment.as_str())),
    )?;
    Ok((visible, identities))
}

fn next_expiry(entries: &[Entry]) -> Option<Instant> {
    entries
        .iter()
        .filter(|entry| !entry.hidden)
        .filter_map(|entry| entry.key.constraints.expires)
        .min()
}

pub(crate) fn require_regular_file(path: &Path) -> io::Result<()> {
    if fs::symlink_metadata(path)?.is_file() {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "The path isn't a regular file.",
        ))
    }
}

fn untrusted_file_flags() -> i32 {
    i32::try_from(
        rustix::fs::OFlags::NOFOLLOW
            .union(rustix::fs::OFlags::NONBLOCK)
            .union(rustix::fs::OFlags::NOCTTY)
            .bits(),
    )
    .expect("the open flags fit")
}

fn with_constraints(key: Arc<LoadedKey>, constraints: KeyConstraints) -> Arc<LoadedKey> {
    if constraints == key.constraints {
        return key;
    }
    Arc::new(LoadedKey {
        stored: key.stored.clone(),
        public_key: key.public_key.clone(),
        comment: key.comment.clone(),
        source: key.source,
        path: key.path.clone(),
        constraints,
    })
}

pub(crate) fn read_bounded(path: &Path) -> io::Result<String> {
    read_bounded_to(path, MAXIMUM_KEY_FILE_LENGTH)
}

pub(crate) fn read_bounded_to(path: &Path, maximum: u64) -> io::Result<String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(untrusted_file_flags())
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "The key file isn't a regular file.",
        ));
    }
    if metadata.len() > maximum {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "The file is too large.",
        ));
    }
    let mut text =
        String::with_capacity(usize::try_from(metadata.len()).map_or(0, |length| length + 1));
    file.take(maximum + 1).read_to_string(&mut text)?;
    if text.len() as u64 > maximum {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "The file is too large.",
        ));
    }
    Ok(text)
}

pub(crate) fn sorted_entries(directory: &Path) -> io::Result<Vec<(String, PathBuf)>> {
    let mut entries = Vec::new();
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        if let Ok(name) = entry.file_name().into_string() {
            entries.push((name, entry.path()));
        }
    }
    entries.sort();
    Ok(entries)
}

fn composite_key(
    path: &Path,
    source: KeySource,
    salt_secret_id: Option<&[u8; SALT_SECRET_ID_LENGTH]>,
) -> Result<LoadedKey, String> {
    let text = read_bounded(path).map_err(|error| reason(&error))?;
    let file = AnyKeyFile::from_armored(&text).map_err(|error| error.to_string())?;
    let Some(salt_secret_id) = salt_secret_id else {
        return Err(MISSING_SALT_SECRET.into());
    };
    if file.salt_secret_id() != salt_secret_id {
        return Err("The key was created with a different salt secret.".into());
    }
    Ok(LoadedKey {
        public_key: file.ssh_public_key(),
        comment: file.comment().to_owned(),
        stored: StoredKey::from(file),
        source,
        path: path.to_owned(),
        constraints: KeyConstraints::default(),
    })
}

pub fn certificate_path(key: &Path) -> PathBuf {
    let name = key
        .file_name()
        .map_or_else(Default::default, |name| name.to_string_lossy());
    let base = name.strip_suffix(KEY_SUFFIX).unwrap_or(&name);
    key.with_file_name(format!("{base}{CERTIFICATE_FILE_SUFFIX}"))
}

fn ignored_problem(subject: &str, reason: &str) -> String {
    format!(
        "Ignored {subject}: {}",
        end_with_period(&lowercase_first(reason))
    )
}

fn certified(key: &LoadedKey) -> Option<Result<LoadedKey, String>> {
    let path = certificate_path(&key.path);
    let ignored = |reason: &dyn std::fmt::Display| {
        ignored_problem(&path.display().to_string(), &reason.to_string())
    };
    let text = match read_bounded(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return None,
        Err(error) => return Some(Err(ignored(&reason(&error)))),
    };
    let certificate = match PublicKey::from_openssh_line(&text) {
        Ok((certificate @ PublicKey::Certificate(_), _))
            if *certificate.plain() == key.public_key =>
        {
            certificate
        }
        Ok(_) => return Some(Err(ignored(&NOT_A_CERTIFICATE_OF_THE_KEY))),
        Err(error) => return Some(Err(ignored(&error))),
    };
    Some(Ok(LoadedKey {
        stored: key.stored.clone(),
        public_key: certificate,
        comment: key.comment.clone(),
        source: key.source,
        path: key.path.clone(),
        constraints: key.constraints.clone(),
    }))
}

fn sk_key(path: &Path) -> Result<LoadedKey, String> {
    let text = read_bounded(path).map_err(|error| reason(&error))?;
    let parsed = openssh_key::parse(&text).map_err(|error| error.to_string())?;
    match parsed.private_key {
        PrivateKey::SkEd25519 {
            application,
            flags,
            key_handle,
        } => Ok(LoadedKey {
            stored: StoredKey::Sk(SkKey {
                application,
                flags,
                key_handle,
            }),
            public_key: parsed.public_key,
            comment: parsed.comment,
            source: KeySource::Declared,
            path: path.to_owned(),
            constraints: KeyConstraints::default(),
        }),
        PrivateKey::MlDsa44Ed25519(_) | PrivateKey::MlDsa87P384(_) => Err(
            "The file has a plaintext private key. To encrypt it, run \"agent-crabs import\"."
                .into(),
        ),
    }
}

pub fn key_file_name(fingerprint: &Fingerprint) -> String {
    let mut name = String::with_capacity(2 * fingerprint.0.len() + KEY_SUFFIX.len());
    for byte in fingerprint.0 {
        let _ = write!(name, "{byte:02x}");
    }
    name.push_str(KEY_SUFFIX);
    name
}

fn has_files(directory: &Path, matches: impl Fn(&str) -> bool) -> bool {
    match sorted_entries(directory) {
        Ok(entries) => entries.iter().any(|(name, _)| matches(name)),
        Err(error) => error.kind() != io::ErrorKind::NotFound,
    }
}

pub(crate) fn has_stored_keys(state: &Path) -> bool {
    let is_key = |name: &str| name.ends_with(KEY_SUFFIX);
    has_files(&state.join(KEYS_DIRECTORY), is_key)
        || has_files(&state.join(EXPORTS_DIRECTORY), is_key)
}

pub(crate) fn has_declared_keys(credentials: &Path) -> bool {
    has_files(credentials, |name| name.starts_with(DECLARED_KEY_PREFIX))
}

pub(crate) fn is_ignored(name: &str) -> bool {
    name.starts_with(HIDDEN_PREFIX)
}

fn candidates(
    credentials: Option<&Path>,
    state: &Path,
    problems: &mut Vec<String>,
) -> Vec<(PathBuf, KeySource, bool)> {
    let mut found = Vec::new();
    if let Some(credentials) = credentials {
        match sorted_entries(credentials) {
            Ok(entries) => {
                for (name, path) in entries {
                    if name.ends_with(CERTIFICATE_FILE_SUFFIX) {
                        continue;
                    }
                    if name.starts_with(DECLARED_KEY_PREFIX) {
                        found.push((path, KeySource::Declared, false));
                    } else if name.starts_with(DECLARED_SK_KEY_PREFIX) {
                        found.push((path, KeySource::Declared, true));
                    }
                }
            }
            Err(error) => problems.push(format!(
                "Can't read the credentials in {}: {}.",
                credentials.display(),
                reason(&error)
            )),
        }
    }
    let keys = state.join(KEYS_DIRECTORY);
    match sorted_entries(&keys) {
        Ok(entries) => {
            for (name, path) in entries {
                if !is_ignored(&name) && name.ends_with(KEY_SUFFIX) {
                    found.push((path, KeySource::State, false));
                }
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => problems.push(format!(
            "Can't read the keys in {}: {}.",
            keys.display(),
            reason(&error)
        )),
    }
    found
}

pub fn load(
    credentials: Option<&Path>,
    state: &Path,
    salt_secret_id: &[u8; SALT_SECRET_ID_LENGTH],
) -> (KeyStore, Vec<String>) {
    load_with(credentials, state, Some(salt_secret_id))
}

pub fn load_with(
    credentials: Option<&Path>,
    state: &Path,
    salt_secret_id: Option<&[u8; SALT_SECRET_ID_LENGTH]>,
) -> (KeyStore, Vec<String>) {
    let mut problems = Vec::new();
    let mut entries = Vec::new();
    let mut identities = IdentitiesBuilder::default();
    let configured = Configured::load(credentials, &mut problems);
    let mut used = HashSet::new();
    for (path, source, is_sk) in candidates(credentials, state, &mut problems) {
        let loaded = if is_sk {
            sk_key(&path)
        } else {
            composite_key(&path, source, salt_secret_id)
        };
        let loaded = loaded.and_then(|mut key| {
            let fingerprint = key.public_key.fingerprint();
            used.insert(fingerprint.to_string());
            key.constraints = configured.constraints_for(&fingerprint)?;
            Ok(key)
        });
        let result = loaded.and_then(|key| {
            identities
                .push(key.public_key.clone(), &key.comment)
                .map_err(|error| error.to_string())?;
            Ok(key)
        });
        match result {
            Ok(key) => {
                let certificate = certified(&key);
                entries.push(Entry::loaded(Arc::new(key)));
                match certificate.map(|loaded| {
                    loaded.and_then(|certificate| {
                        identities
                            .push(certificate.public_key.clone(), &certificate.comment)
                            .map_err(|error| {
                                ignored_problem(
                                    &format!("the certificate of {}", path.display()),
                                    &error.to_string(),
                                )
                            })?;
                        Ok(certificate)
                    })
                }) {
                    None => {}
                    Some(Ok(certificate)) => entries.push(Entry::loaded(Arc::new(certificate))),
                    Some(Err(problem)) => problems.push(problem),
                }
            }
            Err(problem) => {
                problems.push(ignored_problem(&path.display().to_string(), &problem));
            }
        }
    }
    problems.extend(configured.unused(&used).map(|fingerprint| {
        format!(
            "The configured constraints name the key {fingerprint}, but the agent doesn't have this key."
        )
    }));
    let store = KeyStore {
        visible: entries.iter().map(|entry| Arc::clone(&entry.key)).collect(),
        identities: identities.finish(),
        next_expiry: next_expiry(&entries),
        entries,
        configured: Arc::new(configured),
        removed: HashSet::new(),
    };
    (store, problems)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plaintext_composite_key_files_are_refused() {
        for name in ["sshkey-mldsa44_ed25519_1", "sshkey-mldsa87_p384_1"] {
            let path = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/data/openssh")
                .join(name);
            let error = sk_key(&path).err().unwrap();
            assert!(error.contains("agent-crabs import"), "{name}: {error}");
        }
    }

    #[test]
    fn key_files_of_each_kind_are_loaded_with_their_salt_secret() {
        use crate::keyfile::SaltSecret;
        let salt_secret =
            SaltSecret::from_bytes(&std::array::from_fn(|index| u8::try_from(index).unwrap()));
        let other_salt_secret = SaltSecret::from_bytes(&[0x55; 32]);
        for (name, algorithm) in [
            ("vector-1", crate::composite::mldsa44_ed25519::ALGORITHM),
            ("vector-2", crate::composite::mldsa87_p384::ALGORITHM),
        ] {
            let path = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/data/keyfile")
                .join(name);
            let key = composite_key(&path, KeySource::State, Some(&salt_secret.id())).unwrap();
            assert_eq!(key.public_key.algorithm(), algorithm);
            assert_eq!(key.comment, "vector@agent-crabs");
            assert_eq!(
                matches!(key.stored, StoredKey::MlDsa87P384(_)),
                name == "vector-2"
            );
            assert!(key.stored.is_composite());
            assert_eq!(key.stored.wraps().len(), 1);
            assert_eq!(&*key.stored.wraps()[0].credential.label, "Vector Key");
            assert_eq!(
                composite_key(&path, KeySource::State, Some(&other_salt_secret.id())).err(),
                Some("The key was created with a different salt secret.".into())
            );
            assert_eq!(
                composite_key(&path, KeySource::State, None).err(),
                Some(MISSING_SALT_SECRET.into())
            );
        }
    }
}
