use std::collections::HashMap;
use std::fmt;
use std::io;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use clap::Args;
use clap::builder::RangedU64ValueParser;
use rustix::process::{Pid, PidfdFlags, pidfd_open};

use super::keys::{LoadedKey, StoredKey};
use super::log;
use super::session::Session;
use crate::agent::SignPurpose;
use crate::key::Fingerprint;
#[cfg(test)]
use crate::keyring::SEED_LENGTH;
use crate::keyring::{TicketSerial, TicketStore};
use crate::prompt::protocol::Description;
use crate::requester::{NO_TERMINAL, ProcessStat, is_alive, read_into};

pub(crate) const MAXIMUM_TICKET_MINUTES: u64 = 60;
pub(crate) const SECONDS_PER_MINUTE: u64 = 60;
const BUSY_WATCH_INTERVAL: Duration = Duration::from_secs(1);
const IDLE_WATCH_INTERVAL: Duration = Duration::from_secs(60);
const NO_SESSION: i32 = 0;
const TRACER_FIELD: &str = "TracerPid:";
const NOT_TRACED: &str = "0";
const STATUS_PREFIX_LENGTH: usize = 1024;
const DESCRIPTION_PREFIX: &str = "agent-crabs-ticket-";
const USER_AUTHENTICATION_NAME: &str = "userauth";
const SIGNATURE_NAME: &str = "sshsig";
const PURPOSE_SEPARATOR: char = ':';

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TicketPurpose {
    UserAuthentication(Option<String>),
    Signature(Option<String>),
}

impl TicketPurpose {
    pub fn parse(text: &str) -> Option<Self> {
        let (name, filter) = match text.split_once(PURPOSE_SEPARATOR) {
            Some((name, filter)) if !filter.is_empty() => (name, Some(filter.to_owned())),
            Some(_) => return None,
            None => (text, None),
        };
        match name {
            USER_AUTHENTICATION_NAME => Some(Self::UserAuthentication(filter)),
            SIGNATURE_NAME => Some(Self::Signature(filter)),
            _ => None,
        }
    }

    pub fn defaults() -> Vec<Self> {
        vec![Self::UserAuthentication(None), Self::Signature(None)]
    }

    fn permits(&self, purpose: &SignPurpose<'_>, host: Option<Fingerprint>) -> bool {
        match (self, purpose) {
            (Self::UserAuthentication(filter), SignPurpose::UserAuthentication(_)) => filter
                .as_deref()
                .is_none_or(|filter| host.is_some_and(|host| host.to_string() == filter)),
            (Self::Signature(filter), SignPurpose::Signature(signed)) => filter
                .as_deref()
                .is_none_or(|filter| filter == signed.namespace),
            _ => false,
        }
    }
}

fn ticket_minutes() -> RangedU64ValueParser<u64> {
    RangedU64ValueParser::<u64>::new().range(0..=MAXIMUM_TICKET_MINUTES)
}

fn ticket_purpose(text: &str) -> Result<TicketPurpose, String> {
    TicketPurpose::parse(text).ok_or_else(|| {
        format!(
            "\"{text}\" isn't a ticket purpose. Use userauth, userauth:<host key fingerprint>, sshsig, or sshsig:<namespace>."
        )
    })
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct TicketOptions {
    #[arg(long = "ticket-minutes", value_name = "minutes", value_parser = ticket_minutes(), help = "Keep a ticket for this number of minutes.")]
    pub minutes: Option<u64>,
    #[arg(
        long = "ticket-program",
        value_name = "path",
        help = "Allow tickets for this program. Repeat the option to allow more programs."
    )]
    pub programs: Vec<String>,
    #[arg(
        long = "ticket-purpose",
        value_name = "purpose",
        value_parser = ticket_purpose,
        help = "Allow tickets for this purpose. Repeat the option to allow more purposes."
    )]
    pub purposes: Vec<TicketPurpose>,
    #[arg(
        long = "allow-forwarded-tickets",
        help = "Allow tickets for forwarded connections."
    )]
    pub allow_forwarded: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OptionsError {
    TooLong,
    NoProgram,
}

impl fmt::Display for OptionsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLong => write!(
                formatter,
                "the maximum of --ticket-minutes is {MAXIMUM_TICKET_MINUTES}"
            ),
            Self::NoProgram => formatter.write_str("tickets need at least one --ticket-program"),
        }
    }
}

impl TicketOptions {
    pub(crate) fn policy(&self) -> Result<Option<TicketPolicy>, OptionsError> {
        let minutes = self.minutes.unwrap_or_default();
        if minutes == 0 {
            return Ok(None);
        }
        if minutes > MAXIMUM_TICKET_MINUTES {
            return Err(OptionsError::TooLong);
        }
        if self.programs.is_empty() {
            return Err(OptionsError::NoProgram);
        }
        let purposes = if self.purposes.is_empty() {
            TicketPurpose::defaults()
        } else {
            self.purposes.clone()
        };
        Ok(Some(TicketPolicy {
            lifetime: Duration::from_secs(minutes * SECONDS_PER_MINUTE),
            purposes,
            programs: self.programs.clone(),
            allow_forwarded: self.allow_forwarded,
        }))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TicketPolicy {
    pub lifetime: Duration,
    pub purposes: Vec<TicketPurpose>,
    pub programs: Vec<String>,
    pub allow_forwarded: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    NotEncrypted,
    Confirm,
    FailedBind,
    Forwarded,
    NoBind,
    Purpose,
    NoTerminal,
    Traced,
    Gone,
    NoBroker,
    Program,
    OtherTerminal,
    Background,
}

impl fmt::Display for Refusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::NotEncrypted => "the key isn't a post-quantum key",
            Self::Confirm => "the key needs a confirmation",
            Self::FailedBind => "a session bind of the connection failed",
            Self::Forwarded => "the request comes through a forwarded agent",
            Self::NoBind => "the connection has no session bind for this login",
            Self::Purpose => "the purpose isn't allowed",
            Self::NoTerminal => "the program has no terminal",
            Self::Traced => "a debugger traces the program",
            Self::Gone => "the program or its terminal session stopped",
            Self::NoBroker => "the prompt service didn't describe the program",
            Self::Program => "the program isn't allowed",
            Self::OtherTerminal => "the prompt service can't see the terminal",
            Self::Background => "the program isn't in the foreground of its terminal",
        })
    }
}

#[derive(Debug)]
pub struct Terminal {
    pub tty: u32,
    pub session: i32,
    pub leader_start: u64,
    pub leader: OwnedFd,
}

pub trait TerminalSource: Send + Sync {
    fn terminal(&self, pid: u32, pidfd: BorrowedFd<'_>) -> Result<Terminal, Refusal>;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ProcTerminals;

fn read_status(pid: u32) -> io::Result<String> {
    let mut buffer = [0; STATUS_PREFIX_LENGTH];
    let length = read_into(&format!("/proc/{pid}/status"), &mut buffer)?;
    Ok(String::from_utf8_lossy(&buffer[..length]).into_owned())
}

pub(crate) fn is_traced(status: &str) -> bool {
    status
        .lines()
        .find_map(|line| line.strip_prefix(TRACER_FIELD))
        .is_none_or(|tracer| tracer.trim() != NOT_TRACED)
}

pub(crate) const fn in_foreground(stat: &ProcessStat) -> bool {
    stat.process_group == stat.terminal_process_group
}

impl TerminalSource for ProcTerminals {
    fn terminal(&self, pid: u32, pidfd: BorrowedFd<'_>) -> Result<Terminal, Refusal> {
        let stat = ProcessStat::read(pid).map_err(|_| Refusal::Gone)?;
        if stat.tty == NO_TERMINAL || stat.session <= NO_SESSION {
            return Err(Refusal::NoTerminal);
        }
        if !in_foreground(&stat) {
            return Err(Refusal::Background);
        }
        let status = read_status(pid).map_err(|_| Refusal::Gone)?;
        if is_traced(&status) {
            return Err(Refusal::Traced);
        }
        let leader_pid = Pid::from_raw(stat.session).ok_or(Refusal::NoTerminal)?;
        let leader = pidfd_open(leader_pid, PidfdFlags::empty()).map_err(|_| Refusal::Gone)?;
        let leader_pid = leader_pid.as_raw_nonzero().get().unsigned_abs();
        let leader_stat = ProcessStat::read(leader_pid).map_err(|_| Refusal::Gone)?;
        if leader_stat.session != stat.session || !is_alive(&leader) || !is_alive(pidfd) {
            return Err(Refusal::Gone);
        }
        Ok(Terminal {
            tty: stat.tty,
            session: stat.session,
            leader_start: leader_stat.start_time,
            leader,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Binding {
    key: Fingerprint,
    tty: u32,
    session: i32,
    leader_start: u64,
}

pub struct TicketRequest<'a> {
    pub key: &'a LoadedKey,
    pub fingerprint: Fingerprint,
    pub purpose: &'a SignPurpose<'a>,
    pub session: &'a Session,
    pub pid: u32,
    pub pidfd: BorrowedFd<'a>,
}

#[derive(Debug)]
pub struct Prepared {
    binding: Binding,
    leader: OwnedFd,
    epoch: u64,
}

impl Prepared {
    pub const fn tty(&self) -> u32 {
        self.binding.tty
    }
}

#[derive(Debug)]
struct Entry {
    serial: TicketSerial,
    deadline: Instant,
    leader: OwnedFd,
}

impl Entry {
    fn is_valid(&self, now: Instant) -> bool {
        now < self.deadline && is_alive(&self.leader)
    }
}

#[derive(Debug, Default)]
struct State {
    entries: HashMap<Binding, Entry>,
    epoch: u64,
    created: u64,
    stopped: bool,
}

struct Inner {
    store: TicketStore,
    state: Mutex<State>,
    changed: Condvar,
}

impl Inner {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn discard(&self, entry: &Entry) {
        if let Err(error) = self.store.remove(entry.serial) {
            log::debug(format_args!("a ticket was already gone: {error}"));
        }
    }

    fn sweep(&self, state: &mut State) {
        let now = Instant::now();
        state.entries.retain(|_, entry| {
            let valid = entry.is_valid(now);
            if !valid {
                self.discard(entry);
            }
            valid
        });
    }

    fn watch(&self) {
        let mut state = self.state();
        while !state.stopped {
            self.sweep(&mut state);
            let interval = if state.entries.is_empty() {
                IDLE_WATCH_INTERVAL
            } else {
                BUSY_WATCH_INTERVAL
            };
            state = self
                .changed
                .wait_timeout(state, interval)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }
}

pub struct Tickets {
    policy: TicketPolicy,
    terminals: Box<dyn TerminalSource>,
    inner: Arc<Inner>,
}

pub(crate) fn connection_host(
    policy: &TicketPolicy,
    session: &Session,
    purpose: &SignPurpose<'_>,
) -> Result<Option<Fingerprint>, Refusal> {
    if session.bind_failed() {
        return Err(Refusal::FailedBind);
    }
    if session.forwarding_seen() && !policy.allow_forwarded {
        return Err(Refusal::Forwarded);
    }
    match purpose {
        SignPurpose::UserAuthentication(request) => session
            .binds()
            .iter()
            .find(|bind| bind.session_id() == request.session_id)
            .map(|bind| Some(bind.fingerprint()))
            .ok_or(Refusal::NoBind),
        SignPurpose::Signature(_) => Ok(None),
        SignPurpose::Unknown => Err(Refusal::Purpose),
    }
}

impl Tickets {
    pub fn start(
        policy: TicketPolicy,
        store: TicketStore,
        terminals: Box<dyn TerminalSource>,
    ) -> io::Result<Self> {
        let inner = Arc::new(Inner {
            store,
            state: Mutex::new(State::default()),
            changed: Condvar::new(),
        });
        let watcher = Arc::clone(&inner);
        thread::Builder::new()
            .name("tickets".into())
            .spawn(move || watcher.watch())?;
        Ok(Self {
            policy,
            terminals,
            inner,
        })
    }

    pub fn prepare(
        &self,
        request: &TicketRequest<'_>,
        describe: impl FnOnce() -> Option<Description>,
    ) -> Result<Prepared, Refusal> {
        if !matches!(
            request.key.stored,
            StoredKey::MlDsa44Ed25519(_) | StoredKey::MlDsa87P384(_)
        ) {
            return Err(Refusal::NotEncrypted);
        }
        if request.key.constraints.confirm {
            return Err(Refusal::Confirm);
        }
        let host = connection_host(&self.policy, request.session, request.purpose)?;
        if !self
            .policy
            .purposes
            .iter()
            .any(|permitted| permitted.permits(request.purpose, host))
        {
            return Err(Refusal::Purpose);
        }
        let epoch = self.inner.state().epoch;
        let terminal = self.terminals.terminal(request.pid, request.pidfd)?;
        let description = describe().ok_or(Refusal::NoBroker)?;
        let program = description.exe.as_deref().ok_or(Refusal::Program)?;
        if !self
            .policy
            .programs
            .iter()
            .any(|permitted| permitted == program)
        {
            return Err(Refusal::Program);
        }
        if !description.tty_ok {
            return Err(Refusal::OtherTerminal);
        }
        if !is_alive(request.pidfd) || !is_alive(&terminal.leader) {
            return Err(Refusal::Gone);
        }
        Ok(Prepared {
            binding: Binding {
                key: request.fingerprint,
                tty: terminal.tty,
                session: terminal.session,
                leader_start: terminal.leader_start,
            },
            leader: terminal.leader,
            epoch,
        })
    }

    #[cfg(test)]
    pub fn take(&self, prepared: &Prepared) -> Option<zeroize::Zeroizing<[u8; SEED_LENGTH]>> {
        let mut seed = zeroize::Zeroizing::new([0; SEED_LENGTH]);
        self.take_secret(prepared, seed.as_mut_slice())
            .then_some(seed)
    }

    pub fn take_secret(&self, prepared: &Prepared, secret: &mut [u8]) -> bool {
        let mut state = self.inner.state();
        if state.epoch != prepared.epoch {
            return false;
        }
        let Some(entry) = state.entries.get(&prepared.binding) else {
            return false;
        };
        let taken = entry.is_valid(Instant::now())
            && self.inner.store.read_into(entry.serial, secret).is_ok();
        if !taken && let Some(entry) = state.entries.remove(&prepared.binding) {
            self.inner.discard(&entry);
        }
        taken
    }

    #[cfg(test)]
    pub fn grant(&self, prepared: &Prepared, seed: &[u8; SEED_LENGTH]) -> bool {
        self.grant_secret(prepared, seed)
    }

    pub fn grant_secret(&self, prepared: &Prepared, secret: &[u8]) -> bool {
        let Some(deadline) = Instant::now().checked_add(self.policy.lifetime) else {
            return false;
        };
        let Ok(leader) = prepared.leader.try_clone() else {
            return false;
        };
        let mut state = self.inner.state();
        if state.epoch != prepared.epoch || !is_alive(&prepared.leader) {
            return false;
        }
        state.created = state.created.wrapping_add(1);
        let description = format!("{DESCRIPTION_PREFIX}{}", state.created);
        let serial = match self
            .inner
            .store
            .store(&description, secret, self.policy.lifetime)
        {
            Ok(serial) => serial,
            Err(error) => {
                log::warning(format_args!("a ticket can't be kept: {error}"));
                return false;
            }
        };
        let entry = Entry {
            serial,
            deadline,
            leader,
        };
        if let Some(old) = state.entries.insert(prepared.binding, entry) {
            self.inner.discard(&old);
        }
        self.inner.changed.notify_all();
        true
    }

    fn forget_where(&self, mut matches: impl FnMut(&Binding) -> bool) -> usize {
        let mut state = self.inner.state();
        state.epoch = state.epoch.wrapping_add(1);
        let before = state.entries.len();
        state.entries.retain(|binding, entry| {
            let keep = !matches(binding);
            if !keep {
                self.inner.discard(entry);
            }
            keep
        });
        before - state.entries.len()
    }

    pub(crate) fn forget_all(&self) -> usize {
        self.forget_where(|_| true)
    }

    pub(crate) fn forget_key(&self, key: Fingerprint) -> usize {
        self.forget_where(|binding| binding.key == key)
    }

    pub(crate) fn forget_terminal(&self, tty: u32, session: i32) -> usize {
        self.forget_where(|binding| binding.tty == tty && binding.session == session)
    }

    pub fn len(&self) -> usize {
        self.inner.state().entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Drop for Tickets {
    fn drop(&mut self) {
        self.forget_all();
        self.inner.state().stopped = true;
        self.inner.changed.notify_all();
    }
}

impl fmt::Debug for Tickets {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Tickets")
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests;
