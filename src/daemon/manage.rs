use std::fmt;
use std::fs;
use std::io;
use std::os::fd::BorrowedFd;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use zeroize::Zeroizing;

use super::enroll::{AddRequest, CreateRequest, ProveRequest, label};
use super::keys::{
    self, DECLARED_KEY_PREFIX, KEY_SUFFIX, KEYS_DIRECTORY, KeySource, KeyState, KeyStore,
};
use super::keys::{LoadedKey, is_ignored, read_bounded};
use super::log;
use super::peer::Peer;
use super::peer::ROOT_UID;
use super::salt::{self, SaltCell};
use super::server::{Forget, Signer};
use super::signer::SignError;
use crate::composite::CompositeSeed;
use crate::composite::mldsa87_p384::Mldsa87P384Secret;
use crate::key::PublicKey;
use crate::keyfile::{self, AnyKeyFile, SALT_SECRET_ID_LENGTH, SaltSecret};
use crate::manage::{
    EnrollRequest, KeyInfo, KeyList, KeygenRequest, Made, SaltOrigin, Source, Status,
    UnenrollRequest,
};
use crate::openssh_key::{self, PrivateKey};
use crate::storage::{reason, sentence, write_atomically};

pub(crate) const EXPORTS_DIRECTORY: &str = "exports";
const PRIVATE_DIRECTORY_MODE: u32 = 0o700;
const NO_BACKUP_NOTE: &str = "The salt secret has no backup. As root, replace <user> with your user name and run \"agent-crabs salt-secret export --socket /run/agent-crabs/<user>/agent.sock\". Store the output in a secure location.";
const NOT_COMPOSITE: &str = "The file has no ssh-mldsa44-ed25519 or ssh-mldsa87-p384 private key.";
const ALREADY_KNOWN: &str = "The agent already has this key.";
const NO_SUCH_KEY: &str = "The agent has no encrypted key with this fingerprint.";
const NOT_A_CERTIFICATE: &str = "The file isn't an OpenSSH user certificate.";
const DECLARED_CERTIFICATE: &str = "The configuration declares this key, so you must declare its certificate in the configuration.";
const KEY_CHANGED: &str =
    "The key file changed, so the agent reloaded the keys. Try the request again.";
const LOCKED_DURING_CREATION: &str =
    "The agent was locked during the request, so it didn't save the key.";
const LOCKED_DURING_CHANGE: &str =
    "The agent was locked during the request, so it didn't change the key file.";
const NO_SUCH_SECURITY_KEY: &str = "The key doesn't use a security key with this name or number.";
const SAME_NAMES: &str =
    "The key uses two security keys with this name. Specify the number from the list command.";
const LAST_SECURITY_KEY: &str =
    "The key uses only this security key. To delete the key, run the delete command.";
const DELETE_OPERATION: &str = "delete the key";
const EXPORT_OPERATION: &str = "export the key file";
const DECLARED_DELETE: &str =
    "The configuration declares this key. Delete it from the configuration.";
const SALT_CHANGED: &str = "The salt secret changed during the request, so the agent didn't save the key. Create the key again.";
const SALT_CHANGED_DURING_CHANGE: &str =
    "The salt secret changed during the request, so the agent didn't change the key file.";
const DECLARED_REFUSAL: &str =
    "The salt secret is declared in the configuration. Change it in the configuration instead.";

#[derive(Debug)]
pub enum ManageError {
    Sign(SignError),
    Io {
        action: &'static str,
        error: io::Error,
    },
    Refused(&'static str),
    Text(String),
}

impl fmt::Display for ManageError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sign(error) => write!(formatter, "{error}"),
            Self::Io { action, error } => write!(formatter, "{action}: {}.", reason(error)),
            Self::Refused(text) => formatter.write_str(text),
            Self::Text(text) => formatter.write_str(text),
        }
    }
}

impl From<&'static str> for ManageError {
    fn from(text: &'static str) -> Self {
        Self::Refused(text)
    }
}

impl From<String> for ManageError {
    fn from(text: String) -> Self {
        Self::Text(text)
    }
}

impl From<SignError> for ManageError {
    fn from(error: SignError) -> Self {
        Self::Sign(error)
    }
}

enum NewSecret {
    MlDsa44Ed25519(CompositeSeed),
    MlDsa87P384(Mldsa87P384Secret),
}

pub struct Management {
    state: PathBuf,
    credentials: Option<PathBuf>,
    salt: Arc<SaltCell>,
    keys: Arc<KeyState>,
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

const fn failure(action: &'static str) -> impl Fn(io::Error) -> ManageError {
    move |error| ManageError::Io { action, error }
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
        .and_then(|text| AnyKeyFile::from_armored(&text).ok())
        .is_none_or(|file| id.is_none_or(|id| file.salt_secret_id() == id))
}

pub struct Caller<'a> {
    pub signer: &'a dyn Signer,
    pub peer: Peer,
    pub client: Option<BorrowedFd<'a>>,
}

fn private_directory(directory: &Path) -> Result<(), ManageError> {
    match fs::DirBuilder::new()
        .mode(PRIVATE_DIRECTORY_MODE)
        .create(directory)
    {
        Err(error) if error.kind() != io::ErrorKind::AlreadyExists => {
            Err(ManageError::Text(format!(
                "Can't create the directory {}: {}.",
                directory.display(),
                reason(&error)
            )))
        }
        _ => Ok(()),
    }
}

fn used_devices_note(file: &AnyKeyFile) -> String {
    let labels: Vec<&str> = file
        .wraps()
        .iter()
        .map(|wrap| &*wrap.credential.label)
        .collect();
    if labels.len() == 1 {
        format!("This security key can decrypt the key: {}.", labels[0])
    } else {
        format!(
            "These {} security keys can decrypt the key: {}.",
            labels.len(),
            labels.join(", ")
        )
    }
}

fn unchanged(key: &LoadedKey, original: &AnyKeyFile) -> bool {
    read_bounded(&key.path)
        .ok()
        .and_then(|text| AnyKeyFile::from_armored(&text).ok())
        .as_ref()
        == Some(original)
}

fn find_encrypted(
    keys: &KeyState,
    fingerprint: &str,
) -> Result<(Arc<LoadedKey>, AnyKeyFile), ManageError> {
    let keys = keys.read();
    keys.entries()
        .find(|(key, _)| {
            key.stored.is_composite()
                && key.source != KeySource::Runtime
                && key.public_key.fingerprint().to_string() == fingerprint
        })
        .and_then(|(key, _)| Some((Arc::clone(key), key.stored.key_file()?)))
        .ok_or(ManageError::Refused(NO_SUCH_KEY))
}

fn prove(
    caller: &Caller<'_>,
    key: &Arc<LoadedKey>,
    file: AnyKeyFile,
    operation: String,
    salt_secret: Arc<SaltSecret>,
) -> Result<(), ManageError> {
    match file {
        AnyKeyFile::MlDsa44Ed25519(file) => caller.signer.prove(ProveRequest {
            key: Arc::clone(key),
            file,
            operation,
            salt_secret,
            peer: caller.peer,
            client: caller.client,
        }),
        AnyKeyFile::MlDsa87P384(file) => caller.signer.prove_mldsa87_p384(ProveRequest {
            key: Arc::clone(key),
            file,
            operation,
            salt_secret,
            peer: caller.peer,
            client: caller.client,
        }),
    }
}

fn wrap_index(file: &AnyKeyFile, security_key: &str) -> Result<usize, ManageError> {
    let named: Vec<usize> = file
        .wraps()
        .iter()
        .enumerate()
        .filter(|(_, wrap)| *wrap.credential.label == *security_key)
        .map(|(index, _)| index)
        .collect();
    match named[..] {
        [index] => Ok(index),
        [] => Some(security_key)
            .filter(|text| text.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|text| text.parse::<usize>().ok())
            .and_then(|position| position.checked_sub(1))
            .filter(|&index| index < file.wraps().len())
            .ok_or(ManageError::Refused(NO_SUCH_SECURITY_KEY)),
        _ => Err(SAME_NAMES.into()),
    }
}

fn export_exists(path: &Path) -> ManageError {
    ManageError::Text(format!(
        "The file {} already exists. Replace the declared key file with it, and then delete it.",
        path.display()
    ))
}

fn has_key(path: &Path, key: &LoadedKey) -> bool {
    read_bounded(path)
        .ok()
        .and_then(|text| AnyKeyFile::from_armored(&text).ok())
        .is_some_and(|file| file.ssh_public_key() == key.public_key)
}

fn remove_synced(path: &Path) -> Result<bool, ManageError> {
    match fs::remove_file(path) {
        Ok(()) => sync_parent(path).map(|()| true).map_err(|error| {
            ManageError::Text(format!(
                "Deleted the file {}, but can't write its directory: {}.",
                path.display(),
                reason(&error)
            ))
        }),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(ManageError::Text(format!(
            "Can't delete the file {}: {}.",
            path.display(),
            reason(&error)
        ))),
    }
}

fn sync_parent(path: &Path) -> io::Result<()> {
    match path.parent() {
        Some(directory) => fs::File::open(directory)?.sync_all(),
        None => Ok(()),
    }
}

impl Management {
    pub fn new(
        state: PathBuf,
        credentials: Option<PathBuf>,
        salt: Arc<SaltCell>,
        origin: SaltOrigin,
        keys: KeyStore,
        problems: Vec<String>,
    ) -> Self {
        Self {
            state,
            credentials,
            salt,
            keys: Arc::new(KeyState::new(keys)),
            store: Mutex::new(StoreState { origin, problems }),
        }
    }

    pub(crate) const fn keys(&self) -> &Arc<KeyState> {
        &self.keys
    }

    fn store(&self) -> MutexGuard<'_, StoreState> {
        self.store.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn list(&self) -> KeyList {
        let problems = self.store().problems.clone();
        let keys = self.keys.read();
        let keys = keys
            .entries()
            .map(|(key, hidden)| KeyInfo {
                line: key.public_key.to_openssh_line(&key.comment),
                source: source(key.source),
                hidden,
                labels: key
                    .stored
                    .wraps()
                    .iter()
                    .map(|wrap| wrap.credential.label.to_string())
                    .collect(),
            })
            .collect();
        KeyList { keys, problems }
    }

    pub fn status(&self, tickets: usize) -> Status {
        let origin = self.store().origin;
        let locked = self.keys.lock.is_locked();
        let keys = self.keys.read();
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

    pub(crate) fn dependents(&self, id: Option<&[u8; SALT_SECRET_ID_LENGTH]>) -> Vec<String> {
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

    pub(crate) fn export_salt(&self) -> Result<Zeroizing<String>, ManageError> {
        let _store = self.store();
        let secret = self
            .salt
            .current()
            .ok_or(ManageError::Refused(keys::MISSING_SALT_SECRET))?;
        salt::write_marker(&self.state, &secret.id())
            .map_err(failure("Can't write the backup marker"))?;
        Ok(salt::to_text(&secret))
    }

    pub(crate) fn import_salt(&self, text: &str) -> Result<String, ManageError> {
        let mut store = self.store();
        if store.origin == SaltOrigin::Declared {
            return Err(DECLARED_REFUSAL.into());
        }
        let secret = salt::from_text(text).ok_or("The text isn't a backup of a salt secret.")?;
        let id = secret.id();
        if self
            .salt
            .current()
            .is_some_and(|current| current.id() == id)
        {
            salt::write_marker(&self.state, &id)
                .map_err(failure("Can't write the backup marker"))?;
            return Ok("The salt secret is already in use.".into());
        }
        self.refuse_dependents(false)?;
        self.store_secret(&secret)?;
        let mut message = String::from("The agent imported the salt secret.");
        if let Err(error) = salt::write_marker(&self.state, &id) {
            log::warning(format_args!("can't write the backup marker: {error}"));
            message.push_str(
                " The agent can't write the backup marker. Export the salt secret to mark it as backed up.",
            );
        }
        self.replace(&mut store, secret, SaltOrigin::Stored);
        Ok(message)
    }

    pub(crate) fn generate_salt(&self) -> Result<String, ManageError> {
        let mut store = self.store();
        if store.origin == SaltOrigin::Declared {
            return Err(DECLARED_REFUSAL.into());
        }
        self.refuse_dependents(true)?;
        let secret = salt::generate().map_err(failure("Can't generate a salt secret"))?;
        self.store_secret(&secret)?;
        if let Err(error) = salt::remove_marker(&self.state) {
            log::warning(format_args!("can't delete the old backup marker: {error}"));
        }
        self.replace(&mut store, secret, SaltOrigin::Generated);
        Ok("The agent generated a new salt secret. Export it and store a backup in a secure location.".into())
    }

    pub fn keygen(
        &self,
        caller: &Caller<'_>,
        request: &KeygenRequest,
    ) -> Result<Made, ManageError> {
        keyfile::check_comment(&request.comment).map_err(|error| sentence(&error.to_string()))?;
        let seed =
            CompositeSeed::generate().map_err(|error| format!("Can't generate a key: {error}."))?;
        self.make(caller, NewSecret::MlDsa44Ed25519(seed), request)
    }

    pub(crate) fn keygen_mldsa87_p384(
        &self,
        caller: &Caller<'_>,
        request: &KeygenRequest,
    ) -> Result<Made, ManageError> {
        keyfile::check_comment(&request.comment).map_err(|error| sentence(&error.to_string()))?;
        let secret = Mldsa87P384Secret::generate()
            .map_err(|error| format!("Can't generate a key: {error}."))?;
        self.make(caller, NewSecret::MlDsa87P384(secret), request)
    }

    pub(crate) fn import(
        &self,
        caller: &Caller<'_>,
        request: &KeygenRequest,
        private_key: &str,
    ) -> Result<Made, ManageError> {
        let parsed = openssh_key::parse(private_key)
            .map_err(|error| format!("The private key file isn't usable: {}.", error.0))?;
        let secret = match parsed.private_key {
            PrivateKey::MlDsa44Ed25519(seed) => NewSecret::MlDsa44Ed25519(seed),
            PrivateKey::MlDsa87P384(secret) => NewSecret::MlDsa87P384(secret),
            PrivateKey::SkEd25519 { .. } => return Err(NOT_COMPOSITE.into()),
        };
        let request = KeygenRequest {
            comment: if request.comment.is_empty() {
                parsed.comment
            } else {
                request.comment.clone()
            },
            ..request.clone()
        };
        keyfile::check_comment(&request.comment).map_err(|error| sentence(&error.to_string()))?;
        let blob = parsed.public_key.to_blob();
        if self
            .keys
            .read()
            .entries()
            .any(|(key, _)| key.public_key.to_blob() == blob)
        {
            return Err(ALREADY_KNOWN.into());
        }
        self.make(caller, secret, &request)
    }

    fn make(
        &self,
        caller: &Caller<'_>,
        new_secret: NewSecret,
        request: &KeygenRequest,
    ) -> Result<Made, ManageError> {
        let secret = self
            .salt
            .current()
            .ok_or(ManageError::Refused(keys::MISSING_SALT_SECRET))?;
        let id = secret.id();
        let mut notes = Vec::new();
        if self.store().origin != SaltOrigin::Declared && salt::read_marker(&self.state) != Some(id)
        {
            notes.push(NO_BACKUP_NOTE.to_owned());
        }
        let create_request = CreateRequest {
            comment: &request.comment,
            minimum_devices: usize::try_from(request.minimum_devices).unwrap_or(usize::MAX),
            user_verification: request.user_verification,
            salt_secret: secret,
            peer: caller.peer,
            client: caller.client,
        };
        let (file, skipped_devices) = match new_secret {
            NewSecret::MlDsa44Ed25519(seed) => {
                let created = caller.signer.create(&create_request, seed)?;
                (AnyKeyFile::from(created.file), created.skipped)
            }
            NewSecret::MlDsa87P384(key_secret) => {
                let created = caller
                    .signer
                    .create_mldsa87_p384(&create_request, key_secret)?;
                (AnyKeyFile::from(created.file), created.skipped)
            }
        };
        for skipped in &skipped_devices {
            notes.push(format!(
                "The security key {} doesn't support the hmac-secret extension, so the key doesn't use it.",
                label(skipped)
            ));
        }
        notes.push(used_devices_note(&file));
        let mut store = self.after_touch(&id, SALT_CHANGED, LOCKED_DURING_CREATION, None)?;
        let line = self.write_key(&file)?;
        self.reload(&mut store, Some(&id));
        Ok(Made { line, notes })
    }

    pub(crate) fn enroll(
        &self,
        caller: &Caller<'_>,
        request: &EnrollRequest,
    ) -> Result<Made, ManageError> {
        let (key, original) = find_encrypted(&self.keys, &request.fingerprint)?;
        let secret = self
            .salt
            .current()
            .ok_or(ManageError::Refused(keys::MISSING_SALT_SECRET))?;
        let id = secret.id();
        self.refuse_changed(&mut self.store(), &key, &original, Some(&id))?;
        self.refuse_existing_export(&key)?;
        let add_request = AddRequest {
            key: Arc::clone(&key),
            user_verification: request.user_verification,
            salt_secret: secret,
            peer: caller.peer,
            client: caller.client,
        };
        let (added_file, added_label) = match original {
            AnyKeyFile::MlDsa44Ed25519(_) => {
                let added = caller.signer.add(&add_request)?;
                (AnyKeyFile::from(added.file), added.label)
            }
            AnyKeyFile::MlDsa87P384(_) => {
                let added = caller.signer.add_mldsa87_p384(&add_request)?;
                (AnyKeyFile::from(added.file), added.label)
            }
        };
        let mut store = self.after_touch(
            &id,
            SALT_CHANGED_DURING_CHANGE,
            LOCKED_DURING_CHANGE,
            Some((&key, &original)),
        )?;
        let mut notes = vec![if key.source == KeySource::Declared {
            format!("The new key file uses the security key {added_label}.")
        } else {
            format!("The key uses the security key {added_label}.")
        }];
        let (directory, name) = self.replacement(&key, &mut notes)?;
        write_atomically(&directory, &name, added_file.to_armored().as_bytes())
            .map_err(failure("Can't write the key file"))?;
        self.reload(&mut store, Some(&id));
        Ok(Made {
            line: key.public_key.to_openssh_line(&key.comment),
            notes,
        })
    }

    fn after_touch(
        &self,
        id: &[u8; SALT_SECRET_ID_LENGTH],
        salt_changed: &'static str,
        locked: &'static str,
        key: Option<(&LoadedKey, &AnyKeyFile)>,
    ) -> Result<MutexGuard<'_, StoreState>, ManageError> {
        let mut store = self.store();
        if self.salt.current().map(|current| current.id()) != Some(*id) {
            return Err(salt_changed.into());
        }
        if self.keys.lock.is_locked() {
            return Err(locked.into());
        }
        if let Some((key, original)) = key {
            self.refuse_changed(&mut store, key, original, Some(id))?;
        }
        Ok(store)
    }

    fn refuse_changed(
        &self,
        store: &mut StoreState,
        key: &LoadedKey,
        original: &AnyKeyFile,
        id: Option<&[u8; SALT_SECRET_ID_LENGTH]>,
    ) -> Result<(), ManageError> {
        if unchanged(key, original) {
            return Ok(());
        }
        self.reload(store, id);
        Err(KEY_CHANGED.into())
    }

    fn replacement(
        &self,
        key: &LoadedKey,
        notes: &mut Vec<String>,
    ) -> Result<(PathBuf, String), ManageError> {
        if key.source == KeySource::Declared {
            let directory = self.state.join(EXPORTS_DIRECTORY);
            private_directory(&directory)?;
            let name = keys::key_file_name(&key.public_key.fingerprint());
            let path = directory.join(&name);
            if path.symlink_metadata().is_ok() {
                return Err(export_exists(&path));
            }
            notes.push(format!(
                "The configuration declares this key. Replace the declared key file with {}.",
                path.display()
            ));
            return Ok((directory, name));
        }
        let directory = key
            .path
            .parent()
            .ok_or(ManageError::Refused(KEY_CHANGED))?
            .to_path_buf();
        let name = key
            .path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or(ManageError::Refused(KEY_CHANGED))?
            .to_owned();
        Ok((directory, name))
    }

    pub(crate) fn unenroll(
        &self,
        caller: &Caller<'_>,
        request: &UnenrollRequest,
    ) -> Result<Made, ManageError> {
        let (key, original) = find_encrypted(&self.keys, &request.fingerprint)?;
        let index = wrap_index(&original, &request.security_key)?;
        let label = original.wraps()[index].credential.label.to_string();
        let mut remaining = original.clone();
        remaining
            .remove_wrap(index)
            .map_err(|_| ManageError::Refused(LAST_SECURITY_KEY))?;
        let secret = self
            .salt
            .current()
            .ok_or(ManageError::Refused(keys::MISSING_SALT_SECRET))?;
        let id = secret.id();
        self.refuse_changed(&mut self.store(), &key, &original, Some(&id))?;
        self.refuse_existing_export(&key)?;
        prove(
            caller,
            &key,
            remaining.clone(),
            format!("remove the security key {label} from the key"),
            secret,
        )?;
        let mut store = self.after_touch(
            &id,
            SALT_CHANGED_DURING_CHANGE,
            LOCKED_DURING_CHANGE,
            Some((&key, &original)),
        )?;
        let mut notes = vec![if key.source == KeySource::Declared {
            format!("The new key file doesn't use the security key {label}.")
        } else {
            format!(
                "The key no longer uses the security key {label}. Old copies of the key file can still use it."
            )
        }];
        let (directory, name) = self.replacement(&key, &mut notes)?;
        write_atomically(&directory, &name, remaining.to_armored().as_bytes())
            .map_err(failure("Can't write the key file"))?;
        self.reload(&mut store, Some(&id));
        caller
            .signer
            .forget(Forget::Key(key.public_key.fingerprint()));
        Ok(Made {
            line: key.public_key.to_openssh_line(&key.comment),
            notes,
        })
    }

    pub(crate) fn delete(
        &self,
        caller: &Caller<'_>,
        fingerprint: &str,
    ) -> Result<Made, ManageError> {
        let (key, original) = find_encrypted(&self.keys, fingerprint)?;
        let id = self.salt.current().map(|secret| secret.id());
        self.refuse_changed(&mut self.store(), &key, &original, id.as_ref())?;
        if key.source == KeySource::Declared && self.removable(&key).is_empty() {
            return Err(DECLARED_DELETE.into());
        }
        if caller.peer.uid != ROOT_UID {
            let secret = self
                .salt
                .current()
                .ok_or(ManageError::Refused(keys::MISSING_SALT_SECRET))?;
            prove(
                caller,
                &key,
                original.clone(),
                DELETE_OPERATION.into(),
                secret,
            )?;
        }
        let mut store = self.store();
        if self.keys.lock.is_locked() {
            return Err(LOCKED_DURING_CHANGE.into());
        }
        let id = self.salt.current().map(|secret| secret.id());
        self.refuse_changed(&mut store, &key, &original, id.as_ref())?;
        let paths = self.removable(&key);
        if key.source == KeySource::Declared && paths.is_empty() {
            return Err(DECLARED_DELETE.into());
        }
        let mut notes = Vec::new();
        let export = self.export_path(&key);
        if !paths.contains(&export) && export.symlink_metadata().is_ok() {
            notes.push(format!(
                "Kept the file {} because it doesn't contain this key.",
                export.display()
            ));
        }
        let mut failures = Vec::new();
        for path in &paths {
            match remove_synced(path) {
                Ok(true) => notes.push(format!("Deleted the file {}.", path.display())),
                Ok(false) => {}
                Err(failure) => failures.push(failure.to_string()),
            }
        }
        self.reload(&mut store, id.as_ref());
        caller
            .signer
            .forget(Forget::Key(key.public_key.fingerprint()));
        if !failures.is_empty() {
            notes.extend(failures);
            return Err(ManageError::Text(notes.join(" ")));
        }
        if key.source == KeySource::Declared {
            notes.push(DECLARED_DELETE.into());
        }
        Ok(Made {
            line: key.public_key.to_openssh_line(&key.comment),
            notes,
        })
    }

    fn removable(&self, key: &LoadedKey) -> Vec<PathBuf> {
        let certificate = (key.source == KeySource::State)
            .then(|| keys::certificate_path(&key.path))
            .filter(|path| path.symlink_metadata().is_ok());
        let state_file = if key.source == KeySource::State {
            Some(key.path.clone()).filter(|path| path.symlink_metadata().is_ok())
        } else {
            let name = keys::key_file_name(&key.public_key.fingerprint());
            Some(self.state.join(KEYS_DIRECTORY).join(name)).filter(|path| has_key(path, key))
        };
        state_file
            .into_iter()
            .chain(certificate)
            .chain(Some(self.export_path(key)).filter(|path| has_key(path, key)))
            .collect()
    }

    fn export_path(&self, key: &LoadedKey) -> PathBuf {
        self.state
            .join(EXPORTS_DIRECTORY)
            .join(keys::key_file_name(&key.public_key.fingerprint()))
    }

    fn refuse_existing_export(&self, key: &LoadedKey) -> Result<(), ManageError> {
        let path = self.export_path(key);
        if key.source == KeySource::Declared && path.symlink_metadata().is_ok() {
            Err(export_exists(&path))
        } else {
            Ok(())
        }
    }

    pub fn export(&self, caller: &Caller<'_>, fingerprint: &str) -> Result<String, ManageError> {
        let (key, original) = find_encrypted(&self.keys, fingerprint)?;
        let path = self.export_path(&key);
        let file = match read_bounded(&path) {
            Ok(text) => {
                let file = AnyKeyFile::from_armored(&text).map_err(|error| {
                    format!("The file {} isn't valid: {error}.", path.display())
                })?;
                if file.ssh_public_key() != original.ssh_public_key() {
                    return Err(ManageError::Text(format!(
                        "The file {} contains another key.",
                        path.display()
                    )));
                }
                file
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => original,
            Err(error) => {
                return Err(ManageError::Text(format!(
                    "Can't read the file {}: {}.",
                    path.display(),
                    reason(&error)
                )));
            }
        };
        if caller.peer.uid != ROOT_UID {
            let secret = self
                .salt
                .current()
                .ok_or(ManageError::Refused(keys::MISSING_SALT_SECRET))?;
            prove(caller, &key, file.clone(), EXPORT_OPERATION.into(), secret)?;
            if self.keys.lock.is_locked() {
                return Err(LOCKED_DURING_CHANGE.into());
            }
        }
        Ok(file.to_armored())
    }

    pub fn certify(&self, text: &str) -> Result<Made, ManageError> {
        let (certificate, comment) = PublicKey::from_openssh_line(text)
            .map_err(|error| format!("The certificate isn't valid: {error}."))?;
        if !matches!(certificate, PublicKey::Certificate(_)) {
            return Err(NOT_A_CERTIFICATE.into());
        }
        let (key, original) = find_encrypted(&self.keys, &certificate.fingerprint().to_string())?;
        if *certificate.plain() != key.public_key {
            return Err(keys::NOT_A_CERTIFICATE_OF_THE_KEY.into());
        }
        if key.source != KeySource::State {
            return Err(DECLARED_CERTIFICATE.into());
        }
        let mut store = self.store();
        let id = self.salt.current().map(|secret| secret.id());
        self.refuse_changed(&mut store, &key, &original, id.as_ref())?;
        let path = keys::certificate_path(&key.path);
        let line = certificate.to_openssh_line(comment);
        let (Some(directory), Some(name)) = (path.parent(), path.file_name()) else {
            return Err(NO_SUCH_KEY.into());
        };
        write_atomically(
            directory,
            &name.to_string_lossy(),
            format!("{line}\n").as_bytes(),
        )
        .map_err(failure("Can't write the certificate file"))?;
        self.reload(&mut store, id.as_ref());
        Ok(Made {
            line,
            notes: vec![format!("Wrote the file {}.", path.display())],
        })
    }

    pub fn uncertify(&self, fingerprint: &str) -> Result<Made, ManageError> {
        let (key, original) = find_encrypted(&self.keys, fingerprint)?;
        if key.source != KeySource::State {
            return Err(DECLARED_CERTIFICATE.into());
        }
        let mut store = self.store();
        let id = self.salt.current().map(|secret| secret.id());
        self.refuse_changed(&mut store, &key, &original, id.as_ref())?;
        let path = keys::certificate_path(&key.path);
        if !remove_synced(&path)? {
            return Err(ManageError::Text(format!(
                "The key has no certificate file {}.",
                path.display()
            )));
        }
        self.reload(&mut store, id.as_ref());
        Ok(Made {
            line: key.public_key.to_openssh_line(&key.comment),
            notes: vec![format!("Deleted the file {}.", path.display())],
        })
    }

    fn write_key(&self, file: &AnyKeyFile) -> Result<String, ManageError> {
        let directory = self.state.join(KEYS_DIRECTORY);
        private_directory(&directory)?;
        let public_key = file.ssh_public_key();
        let name = keys::key_file_name(&public_key.fingerprint());
        if directory.join(&name).symlink_metadata().is_ok() {
            return Err("A key file with this public key already exists.".into());
        }
        write_atomically(&directory, &name, file.to_armored().as_bytes())
            .map_err(failure("Can't write the key file"))?;
        Ok(public_key.to_openssh_line(file.comment()))
    }

    fn store_secret(&self, secret: &SaltSecret) -> Result<(), ManageError> {
        match salt::store(&self.state, secret) {
            Ok(()) => Ok(()),
            Err(error) if salt::stored_id(&self.state) == Some(secret.id()) => {
                log::warning(format_args!(
                    "the agent wrote the salt secret, but an error occurred: {error}"
                ));
                Ok(())
            }
            Err(error) => Err(ManageError::Io {
                action: "Can't write the salt secret",
                error,
            }),
        }
    }

    fn refuse_dependents(&self, missing_has_dependents: bool) -> Result<(), ManageError> {
        let current = self.salt.current();
        let reason = match &current {
            Some(_) => "These keys use the current salt secret",
            None if missing_has_dependents => {
                "These keys use a salt secret that is missing. Import its backup, or delete the keys"
            }
            None => return Ok(()),
        };
        let id = current.as_ref().map(|current| current.id());
        let dependents = self.dependents(id.as_ref());
        if dependents.is_empty() {
            Ok(())
        } else {
            Err(ManageError::Text(format!(
                "{reason}: {}.",
                dependents.join(", ")
            )))
        }
    }

    fn replace(&self, store: &mut StoreState, secret: SaltSecret, origin: SaltOrigin) {
        let id = secret.id();
        self.salt.replace(secret);
        store.origin = origin;
        self.reload(store, Some(&id));
    }

    fn reload(&self, store: &mut StoreState, id: Option<&[u8; SALT_SECRET_ID_LENGTH]>) {
        let (loaded, problems) = keys::load_with(self.credentials.as_deref(), &self.state, id);
        for problem in &problems {
            log::warning(format_args!("{problem}"));
        }
        store.problems = problems;
        let mut keys = self.keys.write();
        if let Err(error) = keys.reload(loaded) {
            log::error(format_args!("can't reload the keys: {error}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_files_of_each_kind_depend_on_their_salt_secret() {
        let salt_secret =
            SaltSecret::from_bytes(&std::array::from_fn(|index| u8::try_from(index).unwrap()));
        let other_salt_secret = SaltSecret::from_bytes(&[0x55; 32]);
        for name in ["vector-1", "vector-2"] {
            let path = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/data/keyfile")
                .join(name);
            assert!(depends_on(&path, Some(&salt_secret.id())));
            assert!(!depends_on(&path, Some(&other_salt_secret.id())));
            assert!(depends_on(&path, None));
        }
    }
}
