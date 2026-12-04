use std::borrow::Cow;
use std::collections::HashMap;
use std::io;
use std::net::Shutdown;
use std::os::fd::{AsFd as _, BorrowedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use rustix::event::{PollFd, PollFlags, poll};
use rustix::io::Errno;
use std::thread;
use std::time::{Duration, Instant};

use super::activation::Listeners;
use super::keys::{KeyStore, LoadedKey, StoredKey};
use super::log;
use super::peer::{Peer, SocketKind, is_permitted};
use super::workers::Workers;
use crate::agent::message::FAILURE_REPLY;
use crate::agent::purpose::requires_websafe_check;
use crate::agent::{Request, SignPurpose, read_message, sign_response, write_reply};
use crate::prompt::{BrokerRegistry, DeadlineReader};

pub const MAXIMUM_CONNECTIONS: usize = 128;
pub const EVICTION_MARGIN: usize = 16;
pub const MINIMUM_IDLE_TIME: Duration = Duration::from_secs(1);
pub const FRAME_TIMEOUT: Duration = Duration::from_secs(10);
pub const CLIENT_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
pub const MAXIMUM_PENDING_BROKERS: usize = 4;
pub const REGISTER_TIMEOUT: Duration = Duration::from_secs(5);
pub const MAXIMUM_WAITING_WORKERS: usize = 8;
pub const WORKER_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(100);

pub struct SignRequest<'a> {
    pub key: &'a Arc<LoadedKey>,
    pub client: Option<BorrowedFd<'a>>,
    pub data: &'a [u8],
    pub flags: u32,
    pub purpose: &'a SignPurpose<'a>,
    pub peer: Peer,
}

pub trait Signer: Send + Sync {
    fn sign(&self, request: &SignRequest<'_>) -> Option<Vec<u8>>;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct UnavailableSigner;

impl Signer for UnavailableSigner {
    fn sign(&self, request: &SignRequest<'_>) -> Option<Vec<u8>> {
        log::warning(format_args!(
            "refused to sign with {}: signing is not available",
            request.key.public_key.fingerprint()
        ));
        None
    }
}

pub struct Daemon {
    owner: u32,
    keys: KeyStore,
    registry: Arc<BrokerRegistry>,
    signer: Box<dyn Signer>,
    connections: Arc<AtomicUsize>,
    pending_brokers: Arc<AtomicUsize>,
    table: ConnectionTable,
    workers: Arc<Workers>,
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
            keys,
            registry,
            signer,
            connections: Arc::new(AtomicUsize::new(0)),
            pending_brokers: Arc::new(AtomicUsize::new(0)),
            table: ConnectionTable::default(),
            workers: Workers::new("agent-client", MAXIMUM_WAITING_WORKERS, WORKER_IDLE_TIMEOUT),
        })
    }

    pub const fn owner(&self) -> u32 {
        self.owner
    }

    pub fn registry(&self) -> &Arc<BrokerRegistry> {
        &self.registry
    }

    pub fn dispatch(
        &self,
        message: &[u8],
        peer: Peer,
        client: Option<BorrowedFd<'_>>,
    ) -> Cow<'_, [u8]> {
        match Request::parse(message) {
            Ok(Request::RequestIdentities) => Cow::Borrowed(self.keys.identities().answer()),
            Ok(Request::Sign {
                key_blob,
                data,
                flags,
            }) => self
                .sign(key_blob, data, flags, peer, client)
                .map_or(Cow::Borrowed(&FAILURE_REPLY[..]), Cow::Owned),
            Ok(Request::Other { .. }) | Err(_) => Cow::Borrowed(&FAILURE_REPLY[..]),
        }
    }

    fn sign(
        &self,
        key_blob: &[u8],
        data: &[u8],
        flags: u32,
        peer: Peer,
        client: Option<BorrowedFd<'_>>,
    ) -> Option<Vec<u8>> {
        let key = self.keys.find(key_blob)?;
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
        let signature = self.signer.sign(&SignRequest {
            key,
            client,
            data,
            flags,
            purpose: &purpose,
            peer,
        })?;
        Some(sign_response(&signature))
    }

    fn serve(&self, mut stream: UnixStream, peer: Peer, id: u64) {
        if stream
            .set_write_timeout(Some(CLIENT_WRITE_TIMEOUT))
            .is_err()
        {
            return;
        }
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
            let reply = self.dispatch(&message, peer, Some(stream.as_fd()));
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
                log::warning(format_args!("a client connection is not usable: {error}"));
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
                log::warning(format_args!("a prompt broker has no credentials: {error}"));
                return;
            }
        };
        if !is_permitted(SocketKind::Prompt, self.owner, peer.uid) {
            log::warning(format_args!(
                "refused the prompt broker connection of process {} with uid {}",
                peer.pid, peer.uid
            ));
            return;
        }
        let Some(slot) = Slot::take(&self.pending_brokers, MAXIMUM_PENDING_BROKERS) else {
            log::warning(format_args!(
                "refused the prompt broker of process {}: too many connections",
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
                        "the prompt broker of process {} is registered",
                        peer.pid
                    )),
                    Err(error) => log::warning(format_args!(
                        "refused the prompt broker of process {}: {error}",
                        peer.pid
                    )),
                }
            });
        if let Err(error) = spawned {
            log::error(format_args!("no thread for a prompt broker: {error}"));
        }
    }

    fn accept(listener: &UnixListener, mut admit: impl FnMut(UnixStream)) {
        for stream in listener.incoming() {
            match stream {
                Ok(stream) => admit(stream),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => {
                    log::error(format_args!("a connection was not accepted: {error}"));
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
