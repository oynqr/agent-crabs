use std::fs::{self, File, Permissions};
use std::io::{self, Read as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use zeroize::Zeroizing;

use super::keys::require_regular_file;
use crate::keyfile::{SECRET_LENGTH, SaltSecret};
use crate::storage::write_atomically;

pub const SALT_SECRET_NAME: &str = "salt-secret";
const READ_ONLY_MODE: u32 = 0o400;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaltSource {
    Declared,
    Stored,
    Generated,
}

fn read_secret(path: &Path) -> io::Result<Option<SaltSecret>> {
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
    if !metadata.is_file() || metadata.len() != SECRET_LENGTH as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "the salt secret {} must be a file of exactly {SECRET_LENGTH} bytes",
                path.display()
            ),
        ));
    }
    let mut bytes = Zeroizing::new([0; SECRET_LENGTH]);
    file.read_exact(&mut *bytes)?;
    if file.read(&mut [0])? != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the salt secret became longer while it was read",
        ));
    }
    Ok(Some(SaltSecret::from_bytes(&bytes)))
}

pub fn load(
    credentials: Option<&Path>,
    state: &Path,
    may_generate: bool,
) -> io::Result<(SaltSecret, SaltSource)> {
    if let Some(credentials) = credentials
        && let Some(secret) = read_secret(&credentials.join(SALT_SECRET_NAME))?
    {
        return Ok((secret, SaltSource::Declared));
    }
    let stored = state.join(SALT_SECRET_NAME);
    if let Some(secret) = read_secret(&stored)? {
        return Ok((secret, SaltSource::Stored));
    }
    if !may_generate {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "there are keys but no salt secret; restore or declare the salt secret of these keys",
        ));
    }
    let secret = SaltSecret::generate().map_err(|error| io::Error::other(error.to_string()))?;
    write_atomically(state, SALT_SECRET_NAME, secret.as_bytes())?;
    fs::set_permissions(&stored, Permissions::from_mode(READ_ONLY_MODE))?;
    Ok((secret, SaltSource::Generated))
}
