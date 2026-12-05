use std::fmt;
use std::time::Duration;

use linux_keyutils::{
    Key, KeyError, KeyPermissions, KeyPermissionsBuilder, KeyRing, KeyRingIdentifier, KeySerialId,
    Permission,
};
use zeroize::Zeroize as _;

pub const SEED_LENGTH: usize = 64;
const MINIMUM_LIFETIME_SECONDS: u64 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyringError {
    Kernel(KeyError),
    WrongLength(usize),
    LifetimeTooLong,
}

impl fmt::Display for KeyringError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Kernel(error) => write!(formatter, "the kernel keyring failed: {error}"),
            Self::WrongLength(length) => {
                write!(
                    formatter,
                    "the ticket has {length} bytes, not {SEED_LENGTH}"
                )
            }
            Self::LifetimeTooLong => formatter.write_str("the ticket lifetime is too long"),
        }
    }
}

impl std::error::Error for KeyringError {}

impl From<KeyError> for KeyringError {
    fn from(error: KeyError) -> Self {
        Self::Kernel(error)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TicketSerial(i32);

impl TicketSerial {
    fn key(self) -> Key {
        Key::from_id(KeySerialId::new(self.0))
    }
}

pub fn ticket_permissions() -> KeyPermissions {
    KeyPermissionsBuilder::builder()
        .posessor(Permission::VIEW | Permission::READ | Permission::SEARCH)
        .build()
}

#[derive(Debug)]
pub struct TicketStore {
    keyring: KeyRing,
}

impl TicketStore {
    pub fn open() -> Result<Self, KeyringError> {
        let keyring = KeyRing::from_special_id(KeyRingIdentifier::Process, true)?;
        Ok(Self { keyring })
    }

    pub fn store(
        &self,
        description: &str,
        seed: &[u8; SEED_LENGTH],
        lifetime: Duration,
    ) -> Result<TicketSerial, KeyringError> {
        let seconds = usize::try_from(lifetime.as_secs().max(MINIMUM_LIFETIME_SECONDS))
            .map_err(|_| KeyringError::LifetimeTooLong)?;
        let key = self.keyring.add_key(description, seed)?;
        let limited = key
            .set_timeout(seconds)
            .and_then(|()| key.set_perms(ticket_permissions()));
        if let Err(error) = limited {
            let _ = key.invalidate();
            return Err(error.into());
        }
        Ok(TicketSerial(key.get_id().as_raw_id()))
    }

    #[cfg(test)]
    pub fn read(
        &self,
        ticket: TicketSerial,
    ) -> Result<zeroize::Zeroizing<[u8; SEED_LENGTH]>, KeyringError> {
        let mut seed = zeroize::Zeroizing::new([0; SEED_LENGTH]);
        self.read_into(ticket, &mut seed)?;
        Ok(seed)
    }

    pub fn read_into(
        &self,
        ticket: TicketSerial,
        seed: &mut [u8; SEED_LENGTH],
    ) -> Result<(), KeyringError> {
        let length = ticket.key().read(seed)?;
        if length != SEED_LENGTH {
            seed.zeroize();
            return Err(KeyringError::WrongLength(length));
        }
        Ok(())
    }

    pub fn remove(&self, ticket: TicketSerial) -> Result<(), KeyringError> {
        ticket.key().invalidate()?;
        Ok(())
    }

    pub fn permissions(&self, ticket: TicketSerial) -> Result<KeyPermissions, KeyringError> {
        Ok(ticket.key().metadata()?.get_perms())
    }
}

#[cfg(test)]
mod tests;
