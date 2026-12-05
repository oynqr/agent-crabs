use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard};

use zeroize::Zeroizing;

use super::keys::{self, DECLARED_KEY_PREFIX, KEY_SUFFIX, KEYS_DIRECTORY, KeySource, KeyStore};
use super::keys::{StoredKey, is_ignored, read_bounded};
use super::log;
use super::salt::{self, SaltCell};
use crate::keyfile::{KeyFile, SALT_SECRET_ID_LENGTH, SaltSecret};
use crate::manage::{KeyInfo, KeyList, SaltOrigin, Source, Status};

pub const EXPORTS_DIRECTORY: &str = "exports";
const DECLARED_REFUSAL: &str =
    "the salt secret is declared in the configuration; change the configuration instead";

pub struct Management {
    state: PathBuf,
    credentials: Option<PathBuf>,
    salt: Arc<SaltCell>,
    store: Mutex<StoreState>,
}

struct StoreState {
    origin: SaltOrigin,
    problems: Vec<String>,
}

const fn source(source: KeySource) -> Source {
    match source {
        KeySource::Declared => Source::Declared,
        KeySource::State => Source::State,
        KeySource::Runtime => Source::Runtime,
    }
}

fn failure(action: &str) -> impl Fn(io::Error) -> String + '_ {
    move |error| format!("{action}: {error}")
}

fn key_files(directory: &Path, prefix: &str) -> Vec<PathBuf> {
    let entries = match fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Vec::new(),
        Err(_) => return vec![directory.to_path_buf()],
    };
    let mut paths = Vec::new();
    for entry in entries {
        let Ok(entry) = entry else {
            paths.push(directory.to_path_buf());
            continue;
        };
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let matches = if prefix.is_empty() {
            name.ends_with(KEY_SUFFIX)
        } else {
            name.starts_with(prefix)
        };
        if matches && !is_ignored(&name) {
            paths.push(entry.path());
        }
    }
    paths.sort();
    paths.dedup();
    paths
}

fn depends_on(path: &Path, id: Option<&[u8; SALT_SECRET_ID_LENGTH]>) -> bool {
    read_bounded(path)
        .ok()
        .and_then(|text| KeyFile::from_armored(&text).ok())
        .is_none_or(|file| id.is_none_or(|id| file.salt_secret_id() == id))
}

fn read_keys(keys: &RwLock<KeyStore>) -> RwLockReadGuard<'_, KeyStore> {
    keys.read().unwrap_or_else(PoisonError::into_inner)
}

impl Management {
    pub fn new(
        state: PathBuf,
        credentials: Option<PathBuf>,
        salt: Arc<SaltCell>,
        origin: SaltOrigin,
        problems: Vec<String>,
    ) -> Self {
        Self {
            state,
            credentials,
            salt,
            store: Mutex::new(StoreState { origin, problems }),
        }
    }

    fn store(&self) -> MutexGuard<'_, StoreState> {
        self.store.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn list(&self, keys: &RwLock<KeyStore>) -> KeyList {
        let problems = self.store().problems.clone();
        let keys = read_keys(keys);
        let keys = keys
            .entries()
            .map(|(key, hidden)| KeyInfo {
                line: key.public_key.to_openssh_line(&key.comment),
                source: source(key.source),
                hidden,
                labels: match &key.stored {
                    StoredKey::Composite(file) => file
                        .wraps()
                        .iter()
                        .map(|wrap| wrap.credential.label.to_string())
                        .collect(),
                    StoredKey::Sk(_) => Vec::new(),
                },
            })
            .collect();
        KeyList { keys, problems }
    }

    pub fn status(&self, keys: &RwLock<KeyStore>, locked: bool, tickets: usize) -> Status {
        let origin = self.store().origin;
        let keys = read_keys(keys);
        let salt_id = self.salt.current().map(|secret| secret.id());
        let hidden = keys.entries().filter(|(_, hidden)| *hidden).count();
        Status {
            locked,
            keys: u32::try_from(keys.keys().len()).unwrap_or(u32::MAX),
            hidden: u32::try_from(hidden).unwrap_or(u32::MAX),
            tickets: u32::try_from(tickets).unwrap_or(u32::MAX),
            salt: origin,
            salt_exported: salt_id.is_some() && salt::read_marker(&self.state) == salt_id,
            salt_id,
        }
    }

    pub fn dependents(&self, id: Option<&[u8; SALT_SECRET_ID_LENGTH]>) -> Vec<String> {
        let mut paths = key_files(&self.state.join(KEYS_DIRECTORY), "");
        paths.extend(key_files(&self.state.join(EXPORTS_DIRECTORY), ""));
        if let Some(credentials) = &self.credentials {
            paths.extend(key_files(credentials, DECLARED_KEY_PREFIX));
        }
        paths
            .into_iter()
            .filter(|path| depends_on(path, id))
            .map(|path| path.display().to_string())
            .collect()
    }

    pub fn export_salt(&self) -> Result<Zeroizing<String>, String> {
        let _store = self.store();
        let secret = self
            .salt
            .current()
            .ok_or_else(|| keys::MISSING_SALT_SECRET.to_owned())?;
        salt::write_marker(&self.state, &secret.id())
            .map_err(failure("the backup marker cannot be written"))?;
        Ok(salt::to_text(&secret))
    }

    pub fn import_salt(&self, text: &str, keys: &RwLock<KeyStore>) -> Result<String, String> {
        let mut store = self.store();
        if store.origin == SaltOrigin::Declared {
            return Err(DECLARED_REFUSAL.into());
        }
        let secret = salt::from_text(text).ok_or("the text is not a backup of a salt secret")?;
        let id = secret.id();
        if self
            .salt
            .current()
            .is_some_and(|current| current.id() == id)
        {
            salt::write_marker(&self.state, &id)
                .map_err(failure("the backup marker cannot be written"))?;
            return Ok("the salt secret is already in use".into());
        }
        self.refuse_dependents(false)?;
        self.store_secret(&secret)?;
        let mut message = String::from("the salt secret is imported");
        if let Err(error) = salt::write_marker(&self.state, &id) {
            log::warning(format_args!("the backup marker cannot be written: {error}"));
            message.push_str("; the backup marker cannot be written, export the salt secret");
        }
        self.replace(&mut store, secret, SaltOrigin::Stored, keys);
        Ok(message)
    }

    pub fn generate_salt(&self, keys: &RwLock<KeyStore>) -> Result<String, String> {
        let mut store = self.store();
        if store.origin == SaltOrigin::Declared {
            return Err(DECLARED_REFUSAL.into());
        }
        self.refuse_dependents(true)?;
        let secret = salt::generate().map_err(failure("no salt secret can be made"))?;
        self.store_secret(&secret)?;
        if let Err(error) = salt::remove_marker(&self.state) {
            log::warning(format_args!(
                "the old backup marker cannot be removed: {error}"
            ));
        }
        self.replace(&mut store, secret, SaltOrigin::Generated, keys);
        Ok("a new salt secret is made; export it and keep a backup".into())
    }

    fn store_secret(&self, secret: &SaltSecret) -> Result<(), String> {
        match salt::store(&self.state, secret) {
            Ok(()) => Ok(()),
            Err(error) if salt::stored_id(&self.state) == Some(secret.id()) => {
                log::warning(format_args!(
                    "the salt secret is written, but an error occurred: {error}"
                ));
                Ok(())
            }
            Err(error) => Err(format!("the salt secret cannot be written: {error}")),
        }
    }

    fn refuse_dependents(&self, missing_has_dependents: bool) -> Result<(), String> {
        let current = self.salt.current();
        let reason = match &current {
            Some(_) => "these keys use the current salt secret",
            None if missing_has_dependents => {
                "these keys use a salt secret that is missing; import its backup"
            }
            None => return Ok(()),
        };
        let id = current.as_ref().map(|current| current.id());
        let dependents = self.dependents(id.as_ref());
        if dependents.is_empty() {
            Ok(())
        } else {
            Err(format!("{reason}: {}", dependents.join(", ")))
        }
    }

    fn replace(
        &self,
        store: &mut StoreState,
        secret: SaltSecret,
        origin: SaltOrigin,
        keys: &RwLock<KeyStore>,
    ) {
        let id = secret.id();
        self.salt.replace(secret);
        store.origin = origin;
        let (loaded, problems) =
            keys::load_with(self.credentials.as_deref(), &self.state, Some(&id));
        for problem in &problems {
            log::warning(format_args!("{problem}"));
        }
        store.problems = problems;
        let mut keys = keys.write().unwrap_or_else(PoisonError::into_inner);
        if let Err(error) = keys.reload(loaded) {
            log::error(format_args!("the keys cannot be loaded again: {error}"));
        }
    }
}
