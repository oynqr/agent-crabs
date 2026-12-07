use std::fs::{self, File, Permissions};
use std::io::{self, Read as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::sync::{Arc, PoisonError, RwLock};

use base64ct::{Base64, Encoding as _};
use zeroize::Zeroizing;

use super::keys::require_regular_file;
use crate::keyfile::{SALT_SECRET_ID_LENGTH, SECRET_LENGTH, SaltSecret};
use crate::storage::write_atomically;

pub(crate) const SALT_SECRET_NAME: &str = "salt-secret";
pub(crate) const SALT_MARKER_NAME: &str = "salt-secret-exported";
const READ_ONLY_MODE: u32 = 0o400;
const SALT_TEXT_CAPACITY: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaltSource {
    Declared,
    Stored,
    Generated,
}

fn read_secret(path: &Path) -> io::Result<Option<SaltSecret>> {
    read_secret_as(path, false)
}

fn read_declared_secret(path: &Path) -> io::Result<Option<SaltSecret>> {
    read_secret_as(path, true)
}

fn read_secret_as(path: &Path, text_permitted: bool) -> io::Result<Option<SaltSecret>> {
    match require_regular_file(path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    }
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if text_permitted && metadata.is_file() && metadata.len() != SECRET_LENGTH as u64 {
        return read_text_secret(path, &mut file);
    }
    if !metadata.is_file() || metadata.len() != SECRET_LENGTH as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "The salt secret file {} must have exactly {SECRET_LENGTH} bytes.",
                path.display()
            ),
        ));
    }
    let mut bytes = Zeroizing::new([0; SECRET_LENGTH]);
    file.read_exact(&mut *bytes)?;
    if file.read(&mut [0])? != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "The salt secret file changed while the agent read it.",
        ));
    }
    Ok(Some(SaltSecret::from_bytes(&bytes)))
}

fn read_text_secret(path: &Path, file: &mut File) -> io::Result<Option<SaltSecret>> {
    let mut text = Zeroizing::new([0; SALT_TEXT_CAPACITY]);
    let mut length = 0;
    loop {
        let Some(free) = text.get_mut(length..).filter(|free| !free.is_empty()) else {
            return Err(not_export_text(path));
        };
        match file.read(free)? {
            0 => break,
            read => length += read,
        }
    }
    std::str::from_utf8(&text[..length])
        .ok()
        .and_then(from_text)
        .map(Some)
        .ok_or_else(|| not_export_text(path))
}

fn not_export_text(path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!(
            "The salt secret file {} must contain the text that agent-crabs salt-secret export writes.",
            path.display()
        ),
    )
}

pub fn open(
    credentials: Option<&Path>,
    state: &Path,
    may_generate: bool,
) -> io::Result<Option<(SaltSecret, SaltSource)>> {
    if let Some(credentials) = credentials
        && let Some(secret) = read_declared_secret(&credentials.join(SALT_SECRET_NAME))?
    {
        return Ok(Some((secret, SaltSource::Declared)));
    }
    if let Some(secret) = read_secret(&state.join(SALT_SECRET_NAME))? {
        return Ok(Some((secret, SaltSource::Stored)));
    }
    if !may_generate {
        return Ok(None);
    }
    let secret = generate()?;
    store(state, &secret)?;
    Ok(Some((secret, SaltSource::Generated)))
}

pub fn load(
    credentials: Option<&Path>,
    state: &Path,
    may_generate: bool,
) -> io::Result<(SaltSecret, SaltSource)> {
    open(credentials, state, may_generate)?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "The agent has keys but no salt secret. Restore the salt secret from a backup, or declare it in the configuration.",
        )
    })
}

pub fn generate() -> io::Result<SaltSecret> {
    SaltSecret::generate().map_err(|error| io::Error::other(error.to_string()))
}

pub fn store(state: &Path, secret: &SaltSecret) -> io::Result<()> {
    write_atomically(state, SALT_SECRET_NAME, secret.as_bytes())?;
    fs::set_permissions(
        state.join(SALT_SECRET_NAME),
        Permissions::from_mode(READ_ONLY_MODE),
    )
}

pub(crate) fn stored_id(state: &Path) -> Option<[u8; SALT_SECRET_ID_LENGTH]> {
    read_secret(&state.join(SALT_SECRET_NAME))
        .ok()
        .flatten()
        .map(|secret| secret.id())
}

pub(crate) fn write_marker(state: &Path, id: &[u8; SALT_SECRET_ID_LENGTH]) -> io::Result<()> {
    write_atomically(state, SALT_MARKER_NAME, id)
}

pub(crate) fn read_marker(state: &Path) -> Option<[u8; SALT_SECRET_ID_LENGTH]> {
    let path = state.join(SALT_MARKER_NAME);
    require_regular_file(&path).ok()?;
    fs::read(path).ok()?.try_into().ok()
}

pub(crate) fn remove_marker(state: &Path) -> io::Result<()> {
    match fs::remove_file(state.join(SALT_MARKER_NAME)) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

pub(crate) fn to_text(secret: &SaltSecret) -> Zeroizing<String> {
    let mut buffer = Zeroizing::new([0; SALT_TEXT_CAPACITY]);
    let text = Base64::encode(secret.as_bytes(), &mut *buffer)
        .expect("the salt secret text fits in the buffer");
    Zeroizing::new(text.to_owned())
}

pub(crate) fn from_text(text: &str) -> Option<SaltSecret> {
    let mut bytes = Zeroizing::new([0; SECRET_LENGTH]);
    let decoded = Base64::decode(text.trim(), &mut *bytes).ok()?;
    (decoded.len() == SECRET_LENGTH).then(|| SaltSecret::from_bytes(&bytes))
}

#[derive(Debug, Default)]
pub struct SaltCell(RwLock<Option<Arc<SaltSecret>>>);

impl SaltCell {
    pub fn new(secret: Option<SaltSecret>) -> Self {
        Self(RwLock::new(secret.map(Arc::new)))
    }

    pub fn shared(secret: Arc<SaltSecret>) -> Self {
        Self(RwLock::new(Some(secret)))
    }

    pub fn current(&self) -> Option<Arc<SaltSecret>> {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn replace(&self, secret: SaltSecret) {
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(secret));
    }
}
