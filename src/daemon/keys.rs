use std::fs::{self, File};
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::agent::{Identities, IdentityError};
use crate::key::PublicKey;
use crate::keyfile::{KeyFile, SALT_SECRET_ID_LENGTH};
use crate::openssh_key::{self, PrivateKey};

pub const MAXIMUM_KEY_FILE_LENGTH: u64 = 64 * 1024;
pub const KEYS_DIRECTORY: &str = "keys";
pub const KEY_SUFFIX: &str = ".key";
pub const DECLARED_KEY_PREFIX: &str = "key-";
pub const DECLARED_SK_KEY_PREFIX: &str = "sk-";
const HIDDEN_PREFIX: char = '.';

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySource {
    Declared,
    State,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkKey {
    pub application: Box<str>,
    pub flags: u8,
    pub key_handle: Box<[u8]>,
}

#[derive(Debug)]
pub enum StoredKey {
    Composite(Box<KeyFile>),
    Sk(SkKey),
}

#[derive(Debug)]
pub struct LoadedKey {
    pub stored: StoredKey,
    pub public_key: PublicKey,
    pub comment: String,
    pub source: KeySource,
    pub path: PathBuf,
}

#[derive(Debug, Default)]
pub struct KeyStore {
    keys: Vec<Arc<LoadedKey>>,
    identities: Identities,
}

impl KeyStore {
    pub fn push(&mut self, key: LoadedKey) -> Result<(), IdentityError> {
        self.identities.push(key.public_key.clone(), &key.comment)?;
        self.keys.push(Arc::new(key));
        Ok(())
    }

    pub fn identities(&self) -> &Identities {
        &self.identities
    }

    pub fn find(&self, blob: &[u8]) -> Option<&Arc<LoadedKey>> {
        self.identities
            .position(blob)
            .and_then(|index| self.keys.get(index))
    }

    pub fn keys(&self) -> &[Arc<LoadedKey>] {
        &self.keys
    }
}

pub fn require_regular_file(path: &Path) -> io::Result<()> {
    if fs::symlink_metadata(path)?.is_file() {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the path is not a regular file",
        ))
    }
}

fn read_bounded(path: &Path) -> io::Result<String> {
    require_regular_file(path)?;
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the key is not a regular file",
        ));
    }
    if metadata.len() > MAXIMUM_KEY_FILE_LENGTH {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the key file is too large",
        ));
    }
    let mut text = String::new();
    file.take(MAXIMUM_KEY_FILE_LENGTH + 1)
        .read_to_string(&mut text)?;
    if text.len() as u64 > MAXIMUM_KEY_FILE_LENGTH {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the key file is too large",
        ));
    }
    Ok(text)
}

fn sorted_entries(directory: &Path) -> io::Result<Vec<(String, PathBuf)>> {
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
    salt_secret_id: &[u8; SALT_SECRET_ID_LENGTH],
) -> Result<LoadedKey, String> {
    let text = read_bounded(path).map_err(|error| error.to_string())?;
    let file = KeyFile::from_armored(&text).map_err(|error| error.to_string())?;
    if file.salt_secret_id() != salt_secret_id {
        return Err("the key was made with a different salt secret".into());
    }
    Ok(LoadedKey {
        public_key: PublicKey::MlDsa44Ed25519(file.public_key().clone()),
        comment: file.comment().to_owned(),
        stored: StoredKey::Composite(Box::new(file)),
        source,
        path: path.to_owned(),
    })
}

fn sk_key(path: &Path) -> Result<LoadedKey, String> {
    let text = read_bounded(path).map_err(|error| error.to_string())?;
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
        }),
        PrivateKey::MlDsa44Ed25519(_) => Err(
            "the file has a plaintext private key; use \"agent-crabs import\" to encrypt it".into(),
        ),
    }
}

pub fn has_stored_keys(state: &Path) -> bool {
    sorted_entries(&state.join(KEYS_DIRECTORY))
        .is_ok_and(|entries| entries.iter().any(|(name, _)| name.ends_with(KEY_SUFFIX)))
}

pub fn has_declared_keys(credentials: &Path) -> bool {
    sorted_entries(credentials).is_ok_and(|entries| {
        entries.iter().any(|(name, _)| {
            name.starts_with(DECLARED_KEY_PREFIX) || name.starts_with(DECLARED_SK_KEY_PREFIX)
        })
    })
}

fn is_ignored(name: &str) -> bool {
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
                    if name.starts_with(DECLARED_KEY_PREFIX) {
                        found.push((path, KeySource::Declared, false));
                    } else if name.starts_with(DECLARED_SK_KEY_PREFIX) {
                        found.push((path, KeySource::Declared, true));
                    }
                }
            }
            Err(error) => problems.push(format!(
                "the credentials in {} are not readable: {error}",
                credentials.display()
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
            "the keys in {} are not readable: {error}",
            keys.display()
        )),
    }
    found
}

pub fn load(
    credentials: Option<&Path>,
    state: &Path,
    salt_secret_id: &[u8; SALT_SECRET_ID_LENGTH],
) -> (KeyStore, Vec<String>) {
    let mut problems = Vec::new();
    let mut store = KeyStore::default();
    for (path, source, is_sk) in candidates(credentials, state, &mut problems) {
        let loaded = if is_sk {
            sk_key(&path)
        } else {
            composite_key(&path, source, salt_secret_id)
        };
        let result = loaded.and_then(|key| store.push(key).map_err(|error| error.to_string()));
        if let Err(problem) = result {
            problems.push(format!("ignored {}: {problem}", path.display()));
        }
    }
    (store, problems)
}
