use std::collections::HashMap;
use std::io;
use std::net::Shutdown;
use std::ops::Deref;
use std::os::fd::{AsFd as _, BorrowedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{
    Mutex, MutexGuard, OnceLock, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard,
};

use rustix::event::{PollFd, PollFlags, poll};
use rustix::io::Errno;
use std::thread;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

use super::activation::Listeners;
use super::destination;
use super::enroll::{AddRequest, Added, CreateRequest, Created, NO_KEY_CREATION, ProveRequest};
use super::keys::{KeyConstraints, KeySource, SkKey};
use super::keys::{KeyStore, LoadedKey, StoredKey};
use super::lock::{AgentLock, LockError};
use super::log;
use super::manage::{Caller, Management};
use super::peer::{Peer, SocketKind, is_permitted};
use super::session::Session;
use super::workers::Workers;
use crate::agent::Identities;
use crate::agent::add::{AddIdentity, AddedKey};
use crate::agent::message::{
    EXTENSION_FAILURE_REPLY, EXTENSION_RESPONSE, FAILURE_REPLY, LENGTH_PREFIX_LENGTH,
    SUCCESS_REPLY, empty_frame, patch_length,
};
use crate::agent::purpose::requires_websafe_check;
use crate::agent::{Request, SignPurpose, read_message, sign_response, write_reply};
use crate::client::{FORGET_ALL, FORGET_EXTENSION, FORGET_TERMINAL};
use crate::composite::CompositeSeed;
use crate::composite::mldsa87_p384::Mldsa87P384Secret;
use crate::key::{Fingerprint, PublicKey, UserCertificate};
use crate::keyfile::Mldsa87P384Algorithm;
use crate::manage::{
    self, CERTIFY_EXTENSION, DELETE_EXTENSION, ENROLL_EXTENSION, EXPORT_EXTENSION,
    IMPORT_EXTENSION, KEYGEN_EXTENSION, KEYGEN_MLDSA87_P384_EXTENSION, LIST_EXTENSION, Made,
    Outcome, SALT_EXPORT_EXTENSION, SALT_GENERATE_EXTENSION, SALT_IMPORT_EXTENSION,
    STATUS_EXTENSION, UNCERTIFY_EXTENSION, UNENROLL_EXTENSION,
};
use crate::prompt::{BrokerRegistry, DeadlineReader};
use crate::requester::ProcessStat;
use crate::wire::{Reader, Writer as _};

pub const MAXIMUM_CONNECTIONS: usize = 128;
pub(crate) const EVICTION_MARGIN: usize = 16;
pub const MINIMUM_IDLE_TIME: Duration = Duration::from_secs(1);
pub(crate) const FRAME_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const CLIENT_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const MAXIMUM_PENDING_BROKERS: usize = 4;
pub(crate) const REGISTER_TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) const MAXIMUM_WAITING_WORKERS: usize = 8;
pub(crate) const QUERY_EXTENSION: &str = "query";
pub(crate) const SESSION_BIND_EXTENSION: &str = "session-bind@openssh.com";
pub(crate) const VENDOR_EXTENSION_SUFFIX: &str = "@agent-crabs";
pub(crate) const ROOT_UID: u32 = 0;
const SECRET_REPLY_CAPACITY: usize = 256;
const REPLY_HEADER_LENGTH: usize = 2;
pub(crate) const WORKER_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(100);
const NO_TERMINAL: u32 = 0;

pub struct SignRequest<'a> {
    pub key: &'a Arc<LoadedKey>,
    pub client: Option<BorrowedFd<'a>>,
    pub data: &'a [u8],
    pub flags: u32,
    pub purpose: &'a SignPurpose<'a>,
    pub peer: Peer,
    pub forwarded_via: Vec<String>,
    pub session: &'a Session,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Forget {
    All,
    Key(Fingerprint),
    Terminal { tty: u32, session: i32 },
}

pub trait Signer: Send + Sync {
    fn sign(&self, request: &SignRequest<'_>) -> Option<Vec<u8>>;

    fn forget(&self, _scope: Forget) -> usize {
        0
    }

    fn tickets(&self) -> usize {
        0
    }

    fn create(
        &self,
        _request: &CreateRequest<'_>,
        _seed: CompositeSeed,
    ) -> Result<Created, String> {
        Err(NO_KEY_CREATION.into())
    }

    fn add(&self, _request: &AddRequest<'_>) -> Result<Added, String> {
        Err(NO_KEY_CREATION.into())
    }

    fn prove(&self, _request: ProveRequest<'_>) -> Result<(), String> {
        Err(NO_KEY_CREATION.into())
    }

    fn create_mldsa87_p384(
        &self,
        _request: &CreateRequest<'_>,
        _secret: Mldsa87P384Secret,
    ) -> Result<Created<Mldsa87P384Algorithm>, String> {
        Err(NO_KEY_CREATION.into())
    }

    fn add_mldsa87_p384(
        &self,
        _request: &AddRequest<'_>,
    ) -> Result<Added<Mldsa87P384Algorithm>, String> {
        Err(NO_KEY_CREATION.into())
    }

    fn prove_mldsa87_p384(
        &self,
        _request: ProveRequest<'_, Mldsa87P384Algorithm>,
    ) -> Result<(), String> {
        Err(NO_KEY_CREATION.into())
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct UnavailableSigner;

impl Signer for UnavailableSigner {
    fn sign(&self, request: &SignRequest<'_>) -> Option<Vec<u8>> {
        log::warning(format_args!(
            "refused to sign with {}: signing isn't available",
            request.key.public_key.fingerprint()
        ));
        None
    }
}

pub enum Reply {
    Static(&'static [u8]),
    Shared(Arc<[u8]>),
    Owned(Vec<u8>),
    Secret(Zeroizing<Vec<u8>>),
}

impl Deref for Reply {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Self::Static(reply) => reply,
            Self::Shared(reply) => reply,
            Self::Owned(reply) => reply,
            Self::Secret(reply) => reply,
        }
    }
}

fn session_bind(contents: &[u8], peer: Peer, session: &mut Session) -> Reply {
    match session.bind(contents) {
        Ok((outcome, host_key)) => {
            log::debug(format_args!(
                "process {} bound its connection to the host key {} ({outcome:?})",
                peer.pid,
                host_key.fingerprint()
            ));
            status(true)
        }
        Err(error) => {
            log::warning(format_args!(
                "refused a session bind of process {}: {error}",
                peer.pid
            ));
            Reply::Static(&EXTENSION_FAILURE_REPLY)
        }
    }
}

fn salt_text(contents: &[u8]) -> Option<Zeroizing<String>> {
    let mut reader = Reader::new(contents);
    let text = reader.str().ok()?;
    reader.finish().ok()?;
    Some(Zeroizing::new(text.to_owned()))
}

fn change_keys(
    management: &Management,
    caller: &Caller<'_>,
    name: &str,
    contents: &[u8],
) -> Option<Result<Vec<u8>, String>> {
    let made = |result: Result<Made, String>| result.map(|made| manage::encode_made(&made));
    Some(match name {
        KEYGEN_EXTENSION => made(management.keygen(caller, &manage::decode_keygen(contents).ok()?)),
        KEYGEN_MLDSA87_P384_EXTENSION => {
            made(management.keygen_mldsa87_p384(caller, &manage::decode_keygen(contents).ok()?))
        }
        IMPORT_EXTENSION => {
            let (request, private_key) = manage::decode_import(contents).ok()?;
            made(management.import(caller, &request, private_key))
        }
        ENROLL_EXTENSION => made(management.enroll(caller, &manage::decode_enroll(contents).ok()?)),
        UNENROLL_EXTENSION => {
            made(management.unenroll(caller, &manage::decode_unenroll(contents).ok()?))
        }
        DELETE_EXTENSION => {
            made(management.delete(caller, &manage::decode_fingerprint(contents).ok()?))
        }
        EXPORT_EXTENSION => management
            .export(caller, &manage::decode_fingerprint(contents).ok()?)
            .map(|text| manage::encode_text(&text)),
        CERTIFY_EXTENSION => made(management.certify(caller, &manage::decode_text(contents).ok()?)),
        UNCERTIFY_EXTENSION => {
            made(management.uncertify(caller, &manage::decode_fingerprint(contents).ok()?))
        }
        _ => return None,
    })
}

fn public_frame(payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(LENGTH_PREFIX_LENGTH + REPLY_HEADER_LENGTH + payload.len());
    frame.put_u32(0);
    manage::reply(&Outcome::Done(payload), &mut frame);
    patch_length(&mut frame);
    frame
}

const fn status(success: bool) -> Reply {
    if success {
        Reply::Static(&SUCCESS_REPLY)
    } else {
        Reply::Static(&FAILURE_REPLY)
    }
}

pub struct Daemon {
    owner: u32,
    keys: RwLock<KeyStore>,
    lock: AgentLock,
    empty_answer: Arc<[u8]>,
    registry: Arc<BrokerRegistry>,
    signer: Box<dyn Signer>,
    connections: Arc<AtomicUsize>,
    pending_brokers: Arc<AtomicUsize>,
    table: ConnectionTable,
    workers: Arc<Workers>,
    management: OnceLock<Management>,
}

struct Activity {
    stream: UnixStream,
    idle_since: Option<Instant>,
}

#[derive(Default)]
struct ConnectionTable {
    next_id: AtomicU64,
    entries: Mutex<HashMap<u64, Activity>>,
}

impl ConnectionTable {
    fn entries(&self) -> MutexGuard<'_, HashMap<u64, Activity>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn insert(&self, stream: &UnixStream) -> io::Result<u64> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let activity = Activity {
            stream: stream.try_clone()?,
            idle_since: Some(Instant::now()),
        };
        self.entries().insert(id, activity);
        Ok(id)
    }

    fn set_idle(&self, id: u64, idle: bool) {
        if let Some(activity) = self.entries().get_mut(&id) {
            activity.idle_since = idle.then(Instant::now);
        }
    }

    fn remove(&self, id: u64) {
        self.entries().remove(&id);
    }

    fn evict_oldest_idle(&self) -> bool {
        let mut entries = self.entries();
        let now = Instant::now();
        let oldest = entries
            .iter_mut()
            .filter_map(|(_, activity)| activity.idle_since.map(|since| (since, activity)))
            .filter(|(since, activity)| {
                now.duration_since(*since) >= MINIMUM_IDLE_TIME && !has_input(&activity.stream)
            })
            .min_by_key(|(since, _)| *since);
        let Some((_, activity)) = oldest else {
            return false;
        };
        activity.idle_since = None;
        let _ = activity.stream.shutdown(Shutdown::Both);
        true
    }
}

fn has_input(stream: &UnixStream) -> bool {
    let mut descriptors = [PollFd::new(stream, PollFlags::IN)];
    let now = rustix::event::Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    poll(&mut descriptors, Some(&now)).map_or(true, |count| count > 0)
}

fn wait_readable(stream: &UnixStream) -> bool {
    loop {
        let mut descriptors = [PollFd::new(stream, PollFlags::IN)];
        match poll(&mut descriptors, None) {
            Ok(_) => return true,
            Err(Errno::INTR) => {}
            Err(_) => return false,
        }
    }
}

struct Slot(Arc<AtomicUsize>);

impl Slot {
    fn take(counter: &Arc<AtomicUsize>, maximum: usize) -> Option<Self> {
        counter
            .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                (count < maximum).then_some(count + 1)
            })
            .ok()
            .map(|_| Self(Arc::clone(counter)))
    }

    fn take_after_eviction(counter: &Arc<AtomicUsize>) -> Option<Self> {
        Self::take(counter, MAXIMUM_CONNECTIONS + EVICTION_MARGIN)
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Daemon {
    pub fn new(
        owner: u32,
        keys: KeyStore,
        registry: Arc<BrokerRegistry>,
        signer: Box<dyn Signer>,
    ) -> Arc<Self> {
        Arc::new(Self {
            owner,
            keys: RwLock::new(keys),
            lock: AgentLock::default(),
            empty_answer: Identities::new().answer().into(),
            registry,
            signer,
            connections: Arc::new(AtomicUsize::new(0)),
            pending_brokers: Arc::new(AtomicUsize::new(0)),
            table: ConnectionTable::default(),
            workers: Workers::new("agent-client", MAXIMUM_WAITING_WORKERS, WORKER_IDLE_TIMEOUT),
            management: OnceLock::new(),
        })
    }

    pub fn set_management(&self, management: Management) -> bool {
        self.management.set(management).is_ok()
    }

    #[cfg(test)]
    pub(crate) const fn owner(&self) -> u32 {
        self.owner
    }

    fn store(&self) -> RwLockReadGuard<'_, KeyStore> {
        let now = Instant::now();
        let store = self.keys.read().unwrap_or_else(PoisonError::into_inner);
        if !store.needs_expiry(now) {
            return store;
        }
        drop(store);
        self.store_mut().expire(now);
        self.keys.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn store_mut(&self) -> RwLockWriteGuard<'_, KeyStore> {
        self.keys.write().unwrap_or_else(PoisonError::into_inner)
    }

    #[cfg(test)]
    pub(crate) fn key_count(&self) -> usize {
        self.store().keys().len()
    }

    pub fn dispatch(&self, message: &[u8], peer: Peer, client: Option<BorrowedFd<'_>>) -> Reply {
        self.dispatch_on(message, peer, client, &mut Session::default())
    }

    pub fn dispatch_on(
        &self,
        message: &[u8],
        peer: Peer,
        client: Option<BorrowedFd<'_>>,
        session: &mut Session,
    ) -> Reply {
        let request = match Request::parse(message) {
            Ok(request) => request,
            Err(error) => {
                log::info(format_args!(
                    "refused a malformed request of process {}: {error}",
                    peer.pid
                ));
                return status(false);
            }
        };
        if self.lock.is_locked() {
            return self.dispatch_locked(&request, peer, session);
        }
        match request {
            Request::RequestIdentities => Reply::Shared(self.identities(session)),
            Request::Sign {
                key_blob,
                data,
                flags,
            } => self
                .sign(key_blob, data, flags, peer, client, session)
                .map_or(status(false), Reply::Owned),
            Request::AddIdentity(add) => status(self.add(&add, peer)),
            Request::RemoveIdentity { key_blob } => status(self.remove(key_blob, peer)),
            Request::RemoveAllIdentities => {
                self.store_mut().remove_all();
                self.signer.forget(Forget::All);
                log::notice(format_args!(
                    "process {} removed all keys from the agent",
                    peer.pid
                ));
                status(true)
            }
            Request::Lock { passphrase } => status(self.lock_agent(passphrase, peer)),
            Request::Extension { name, contents } => {
                self.extension(name, contents, peer, client, session)
            }
            Request::Unlock { .. } | Request::Other { .. } => status(false),
        }
    }

    fn dispatch_locked(&self, request: &Request<'_>, peer: Peer, session: &mut Session) -> Reply {
        match request {
            Request::RequestIdentities => Reply::Shared(Arc::clone(&self.empty_answer)),
            Request::Unlock { passphrase } => status(self.unlock_agent(passphrase, peer)),
            Request::Extension { name, contents } if *name == SESSION_BIND_EXTENSION => {
                session_bind(contents, peer, session)
            }
            Request::Extension { name, contents }
                if *name == STATUS_EXTENSION && self.vendor_extension_permitted(peer, session) =>
            {
                self.manage(name, contents, peer, None)
            }
            _ => status(false),
        }
    }

    fn extension(
        &self,
        name: &str,
        contents: &[u8],
        peer: Peer,
        client: Option<BorrowedFd<'_>>,
        session: &mut Session,
    ) -> Reply {
        match name {
            SESSION_BIND_EXTENSION => session_bind(contents, peer, session),
            QUERY_EXTENSION => {
                let mut reply = empty_frame(EXTENSION_RESPONSE, 0);
                reply.put_str(QUERY_EXTENSION);
                reply.put_str(SESSION_BIND_EXTENSION);
                patch_length(&mut reply);
                Reply::Owned(reply)
            }
            _ if name.ends_with(VENDOR_EXTENSION_SUFFIX) => {
                if !self.vendor_extension_permitted(peer, session) {
                    log::warning(format_args!(
                        "refused the extension {name} for process {}: the connection is bound to an SSH session or the process isn't allowed",
                        peer.pid
                    ));
                    return status(false);
                }
                match name {
                    FORGET_EXTENSION => status(self.forget_tickets(contents, peer)),
                    LIST_EXTENSION
                    | STATUS_EXTENSION
                    | KEYGEN_EXTENSION
                    | KEYGEN_MLDSA87_P384_EXTENSION
                    | IMPORT_EXTENSION
                    | ENROLL_EXTENSION
                    | UNENROLL_EXTENSION
                    | DELETE_EXTENSION
                    | EXPORT_EXTENSION
                    | CERTIFY_EXTENSION
                    | UNCERTIFY_EXTENSION
                    | SALT_EXPORT_EXTENSION
                    | SALT_IMPORT_EXTENSION
                    | SALT_GENERATE_EXTENSION => self.manage(name, contents, peer, client),
                    _ => status(false),
                }
            }
            _ => status(false),
        }
    }

    fn manage(
        &self,
        name: &str,
        contents: &[u8],
        peer: Peer,
        client: Option<BorrowedFd<'_>>,
    ) -> Reply {
        let Some(management) = self.management.get() else {
            return status(false);
        };
        if name == LIST_EXTENSION || name == STATUS_EXTENSION {
            if !contents.is_empty() {
                return status(false);
            }
            drop(self.store());
            let payload = if name == LIST_EXTENSION {
                manage::encode_list(&management.list(&self.keys))
            } else {
                manage::encode_status(&management.status(
                    &self.keys,
                    self.lock.is_locked(),
                    self.signer.tickets(),
                ))
            };
            return Reply::Owned(public_frame(&payload));
        }
        let caller = Caller {
            signer: &*self.signer,
            peer,
            client,
            keys: &self.keys,
            lock: &self.lock,
        };
        let mut payload = Zeroizing::new(Vec::with_capacity(SECRET_REPLY_CAPACITY));
        let result = match name {
            SALT_EXPORT_EXTENSION | SALT_GENERATE_EXTENSION if !contents.is_empty() => {
                return status(false);
            }
            KEYGEN_EXTENSION
            | KEYGEN_MLDSA87_P384_EXTENSION
            | IMPORT_EXTENSION
            | ENROLL_EXTENSION
            | UNENROLL_EXTENSION
            | DELETE_EXTENSION
            | EXPORT_EXTENSION
            | CERTIFY_EXTENSION
            | UNCERTIFY_EXTENSION => match change_keys(management, &caller, name, contents) {
                Some(result) => result.map(|reply| payload.extend(reply)),
                None => return status(false),
            },
            _ if peer.uid != ROOT_UID => {
                Err("Only root can print or change the salt secret.".to_owned())
            }
            SALT_EXPORT_EXTENSION => management.export_salt().map(|text| payload.put_str(&text)),
            SALT_IMPORT_EXTENSION => match salt_text(contents) {
                Some(text) => management
                    .import_salt(&text, &self.keys)
                    .map(|message| payload.put_str(&message)),
                None => return status(false),
            },
            _ => management
                .generate_salt(&self.keys)
                .map(|message| payload.put_str(&message)),
        };
        match &result {
            Ok(()) => log::notice(format_args!("process {} used {name}", peer.pid)),
            Err(reason) => log::warning(format_args!(
                "refused {name} for process {}: {reason}",
                peer.pid
            )),
        }
        let outcome = match &result {
            Ok(()) => Outcome::Done(&payload),
            Err(reason) => Outcome::Refused(reason),
        };
        let mut frame = Zeroizing::new(Vec::with_capacity(
            LENGTH_PREFIX_LENGTH + SECRET_REPLY_CAPACITY + payload.len(),
        ));
        frame.put_u32(0);
        manage::reply(&outcome, &mut frame);
        patch_length(&mut frame);
        Reply::Secret(frame)
    }

    fn forget_tickets(&self, contents: &[u8], peer: Peer) -> bool {
        let mut reader = Reader::new(contents);
        let Ok(scope) = reader.u8() else {
            return false;
        };
        if reader.finish().is_err() {
            return false;
        }
        let scope = match scope {
            FORGET_ALL => Forget::All,
            FORGET_TERMINAL => match ProcessStat::read(peer.pid) {
                Ok(stat) if stat.tty != NO_TERMINAL => Forget::Terminal {
                    tty: stat.tty,
                    session: stat.session,
                },
                _ => {
                    log::info(format_args!(
                        "process {} asked to end the tickets of its terminal, but it has no terminal",
                        peer.pid
                    ));
                    return false;
                }
            },
            _ => return false,
        };
        let forgotten = self.signer.forget(scope);
        log::notice(format_args!(
            "process {} ended {forgotten} {}",
            peer.pid,
            if forgotten == 1 { "ticket" } else { "tickets" }
        ));
        true
    }

    pub(crate) fn vendor_extension_permitted(&self, peer: Peer, session: &Session) -> bool {
        !session.bind_attempted() && (peer.uid == self.owner || peer.uid == ROOT_UID)
    }

    fn lock_agent(&self, passphrase: &[u8], peer: Peer) -> bool {
        match self.lock.lock(passphrase) {
            Ok(()) => {
                self.signer.forget(Forget::All);
                log::notice(format_args!("process {} locked the agent", peer.pid));
                true
            }
            Err(error) => {
                log::info(format_args!(
                    "process {} didn't lock the agent: {error:?}",
                    peer.pid
                ));
                false
            }
        }
    }

    fn unlock_agent(&self, passphrase: &[u8], peer: Peer) -> bool {
        match self.lock.unlock(passphrase) {
            Ok(()) => {
                log::notice(format_args!("process {} unlocked the agent", peer.pid));
                true
            }
            Err(LockError::WrongPassphrase(delay)) => {
                log::warning(format_args!(
                    "process {} gave a wrong passphrase to unlock the agent",
                    peer.pid
                ));
                thread::sleep(delay);
                false
            }
            Err(error) => {
                log::info(format_args!(
                    "process {} didn't unlock the agent: {error:?}",
                    peer.pid
                ));
                false
            }
        }
    }

    fn add(&self, add: &AddIdentity<'_>, peer: Peer) -> bool {
        let refuse = |reason: &str| {
            log::warning(format_args!(
                "refused to add a key for process {}: {reason}",
                peer.pid
            ));
            false
        };
        let AddedKey::SkEd25519 {
            certificate,
            key,
            application,
            flags,
            key_handle,
        } = add.key
        else {
            return match add.key {
                AddedKey::PlaintextComposite => refuse(
                    "the post-quantum key isn't encrypted. To add it, run agent-crabs import",
                ),
                _ => refuse("only security key (sk-ssh-ed25519) keys can be added"),
            };
        };
        if !add.constraints.has_internal_provider() {
            return refuse("only the internal security key provider is supported");
        }
        let expires = match add.constraints.lifetime {
            Some(seconds) => {
                match Instant::now().checked_add(Duration::from_secs(seconds.into())) {
                    Some(expires) => Some(expires),
                    None => return refuse("the lifetime is too long"),
                }
            }
            None => None,
        };
        let destinations = match add.constraints.destinations {
            Some(data) => match crate::agent::destination::parse(data) {
                Ok(destinations) => Some(Arc::from(destinations)),
                Err(error) => return refuse(&error.to_string()),
            },
            None => None,
        };
        let plain = PublicKey::SkEd25519 {
            key: *key,
            application: application.into(),
        };
        let public_key = match certificate.map(UserCertificate::parse) {
            None => plain,
            Some(Ok(certificate)) if *certificate.key() == plain => {
                PublicKey::Certificate(Arc::new(certificate))
            }
            Some(Ok(_)) => return refuse("the certificate isn't for this key"),
            Some(Err(error)) => return refuse(&error.to_string()),
        };
        let fingerprint = public_key.fingerprint();
        let algorithm = public_key.algorithm();
        let loaded = LoadedKey {
            stored: StoredKey::Sk(SkKey {
                application: application.into(),
                flags,
                key_handle: key_handle.into(),
            }),
            public_key,
            comment: String::from_utf8_lossy(add.comment).into_owned(),
            source: KeySource::Runtime,
            path: PathBuf::new(),
            constraints: KeyConstraints {
                confirm: add.constraints.confirm,
                expires,
                destinations,
            },
        };
        match self.store_mut().add(loaded) {
            Ok(()) => {
                log::notice(format_args!(
                    "process {} added the key {fingerprint} ({algorithm})",
                    peer.pid
                ));
                true
            }
            Err(error) => refuse(&error.to_string()),
        }
    }

    fn remove(&self, key_blob: &[u8], peer: Peer) -> bool {
        let fingerprint = self
            .store()
            .find(key_blob)
            .map(|key| key.public_key.fingerprint());
        let removed = self.store_mut().remove(key_blob);
        if let Some(fingerprint) = fingerprint {
            self.signer.forget(Forget::Key(fingerprint));
        }
        if removed {
            log::notice(format_args!("process {} removed a key", peer.pid));
        }
        removed
    }

    fn identities(&self, session: &Session) -> Arc<[u8]> {
        let store = self.store();
        if !store.has_destinations() {
            return store.answer();
        }
        let now = destination::now();
        store.answer_where(|key| {
            key.constraints
                .destinations
                .as_deref()
                .is_none_or(|destinations| {
                    destination::identity_permitted(destinations, session, None, now)
                })
        })
    }

    fn sign(
        &self,
        key_blob: &[u8],
        data: &[u8],
        flags: u32,
        peer: Peer,
        client: Option<BorrowedFd<'_>>,
        session: &Session,
    ) -> Option<Vec<u8>> {
        let generation = self.lock.generation();
        if self.lock.is_locked() {
            return None;
        }
        let key = Arc::clone(self.store().find(key_blob)?);
        let purpose = SignPurpose::parse(data, key_blob);
        if let StoredKey::Sk(sk) = &key.stored
            && requires_websafe_check(&sk.application)
            && !purpose.is_websafe()
        {
            log::warning(format_args!(
                "refused to sign unknown data with the web key {} for process {}",
                key.public_key.fingerprint(),
                peer.pid
            ));
            return None;
        }
        if let Some(destinations) = &key.constraints.destinations
            && let Err(refusal) =
                destination::check_sign(destinations, session, &purpose, destination::now())
        {
            log::warning(format_args!(
                "refused to sign with the destination-constrained key {} for process {}: {refusal}",
                key.public_key.fingerprint(),
                peer.pid
            ));
            return None;
        }
        let signature = self.signer.sign(&SignRequest {
            key: &key,
            client,
            data,
            flags,
            purpose: &purpose,
            peer,
            forwarded_via: session.forwarding_chain(),
            session,
        });
        self.forget_stale_tickets(&key, generation);
        Some(sign_response(&signature?))
    }

    fn forget_stale_tickets(&self, key: &Arc<LoadedKey>, generation: u64) {
        if self.lock.generation() != generation || self.lock.is_locked() {
            self.signer.forget(Forget::All);
        } else if !self
            .store()
            .keys()
            .iter()
            .any(|kept| Arc::ptr_eq(kept, key))
        {
            self.signer
                .forget(Forget::Key(key.public_key.fingerprint()));
        }
    }

    fn serve(&self, mut stream: UnixStream, peer: Peer, id: u64) {
        if stream
            .set_write_timeout(Some(CLIENT_WRITE_TIMEOUT))
            .is_err()
        {
            return;
        }
        let mut session = Session::default();
        loop {
            self.table.set_idle(id, true);
            if !wait_readable(&stream) {
                break;
            }
            self.table.set_idle(id, false);
            let Ok(Some(message)) = read_message(&mut DeadlineReader {
                stream: &stream,
                deadline: Instant::now() + FRAME_TIMEOUT,
            }) else {
                break;
            };
            let reply = self.dispatch_on(&message, peer, Some(stream.as_fd()), &mut session);
            if write_reply(&mut stream, &reply).is_err() {
                break;
            }
        }
    }

    fn admit_client(self: &Arc<Self>, stream: UnixStream) {
        let peer = match Peer::of(&stream) {
            Ok(peer) => peer,
            Err(error) => {
                log::warning(format_args!("a client has no credentials: {error}"));
                return;
            }
        };
        if !is_permitted(SocketKind::Agent, self.owner, peer.uid) {
            log::warning(format_args!(
                "refused the agent connection of process {} with uid {}",
                peer.pid, peer.uid
            ));
            return;
        }
        let slot = Slot::take(&self.connections, MAXIMUM_CONNECTIONS).or_else(|| {
            let slot = Slot::take_after_eviction(&self.connections)?;
            self.table.evict_oldest_idle().then_some(slot)
        });
        let Some(slot) = slot else {
            log::warning(format_args!(
                "refused the agent connection of process {}: too many connections",
                peer.pid
            ));
            return;
        };
        let id = match self.table.insert(&stream) {
            Ok(id) => id,
            Err(error) => {
                log::warning(format_args!("a client connection isn't usable: {error}"));
                return;
            }
        };
        let daemon = Arc::clone(self);
        let started = self.workers.execute(Box::new(move || {
            let _slot = slot;
            daemon.serve(stream, peer, id);
            daemon.table.remove(id);
        }));
        if let Err(error) = started {
            self.table.remove(id);
            log::error(format_args!("no thread for a client: {error}"));
        }
    }

    fn admit_broker(self: &Arc<Self>, stream: UnixStream) {
        let peer = match Peer::of(&stream) {
            Ok(peer) => peer,
            Err(error) => {
                log::warning(format_args!("a prompt service has no credentials: {error}"));
                return;
            }
        };
        if !is_permitted(SocketKind::Prompt, self.owner, peer.uid) {
            log::warning(format_args!(
                "refused the prompt service connection of process {} with uid {}",
                peer.pid, peer.uid
            ));
            return;
        }
        let Some(slot) = Slot::take(&self.pending_brokers, MAXIMUM_PENDING_BROKERS) else {
            log::warning(format_args!(
                "refused the prompt service of process {}: too many connections",
                peer.pid
            ));
            return;
        };
        let daemon = Arc::clone(self);
        let spawned = thread::Builder::new()
            .name("broker-register".into())
            .spawn(move || {
                let _slot = slot;
                match daemon
                    .registry
                    .register(stream, Instant::now() + REGISTER_TIMEOUT)
                {
                    Ok(()) => log::notice(format_args!(
                        "the prompt service of process {} is registered",
                        peer.pid
                    )),
                    Err(error) => log::warning(format_args!(
                        "refused the prompt service of process {}: {error}",
                        peer.pid
                    )),
                }
            });
        if let Err(error) = spawned {
            log::error(format_args!("no thread for a prompt service: {error}"));
        }
    }

    fn accept(listener: &UnixListener, mut admit: impl FnMut(UnixStream)) {
        for stream in listener.incoming() {
            match stream {
                Ok(stream) => admit(stream),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => {
                    log::error(format_args!("a connection wasn't accepted: {error}"));
                    thread::sleep(ACCEPT_RETRY_DELAY);
                }
            }
        }
    }

    pub fn run(self: &Arc<Self>, listeners: Listeners) -> io::Result<()> {
        let Listeners { agent, prompt } = listeners;
        let daemon = Arc::clone(self);
        thread::Builder::new()
            .name("prompt-accept".into())
            .spawn(move || Self::accept(&prompt, |stream| daemon.admit_broker(stream)))?;
        Self::accept(&agent, |stream| self.admit_client(stream));
        Ok(())
    }
}
