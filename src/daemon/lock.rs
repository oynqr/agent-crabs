use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use sha2::{Digest as _, Sha512};
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

pub(crate) const SALT_LENGTH: usize = 16;
pub(crate) const DIGEST_LENGTH: usize = 64;
pub(crate) const FAILURE_DELAY_STEP: Duration = Duration::from_millis(100);
pub(crate) const MAXIMUM_FAILURE_STEPS: u32 = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockError {
    EmptyPassphrase,
    AlreadyLocked,
    NotLocked,
    Randomness,
    WrongPassphrase(Duration),
}

#[derive(Debug)]
struct Secret {
    salt: [u8; SALT_LENGTH],
    digest: Zeroizing<[u8; DIGEST_LENGTH]>,
}

fn digest(salt: &[u8; SALT_LENGTH], passphrase: &[u8]) -> Zeroizing<[u8; DIGEST_LENGTH]> {
    let mut hasher = Sha512::new();
    hasher.update(salt);
    hasher.update(passphrase);
    Zeroizing::new(hasher.finalize().into())
}

#[derive(Debug, Default)]
struct State {
    secret: Option<Secret>,
    failures: u32,
    not_before: Option<Instant>,
}

#[derive(Debug, Default)]
pub struct AgentLock {
    state: Mutex<State>,
    attempts: Mutex<()>,
    generation: AtomicU64,
}

impl AgentLock {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation.load(Ordering::SeqCst)
    }

    pub(crate) fn is_locked(&self) -> bool {
        self.state().secret.is_some()
    }

    pub fn lock(&self, passphrase: &[u8]) -> Result<(), LockError> {
        if passphrase.is_empty() {
            return Err(LockError::EmptyPassphrase);
        }
        let mut state = self.state();
        if state.secret.is_some() {
            return Err(LockError::AlreadyLocked);
        }
        let mut salt = [0; SALT_LENGTH];
        getrandom::fill(&mut salt).map_err(|_| LockError::Randomness)?;
        state.secret = Some(Secret {
            digest: digest(&salt, passphrase),
            salt,
        });
        self.generation.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    pub fn unlock(&self, passphrase: &[u8]) -> Result<(), LockError> {
        if passphrase.is_empty() {
            return Err(LockError::EmptyPassphrase);
        }
        let _turn = self.attempts.lock().unwrap_or_else(PoisonError::into_inner);
        let not_before = self.state().not_before;
        if let Some(wait) =
            not_before.and_then(|not_before| not_before.checked_duration_since(Instant::now()))
        {
            thread::sleep(wait);
        }
        let mut state = self.state();
        let Some(secret) = &state.secret else {
            return Err(LockError::NotLocked);
        };
        let now = Instant::now();
        let candidate = digest(&secret.salt, passphrase);
        if bool::from(candidate[..].ct_eq(&secret.digest[..])) {
            *state = State::default();
            return Ok(());
        }
        state.failures = (state.failures + 1).min(MAXIMUM_FAILURE_STEPS);
        let delay = FAILURE_DELAY_STEP * state.failures;
        state.not_before = Some(now + delay);
        Err(LockError::WrongPassphrase(delay))
    }
}
