use std::borrow::Cow;
use std::io;
use std::os::fd::{AsFd as _, BorrowedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use super::activation::Listeners;
use super::keys::{KeyStore, LoadedKey, StoredKey};
use super::log;
use super::peer::{Peer, SocketKind, is_permitted};
use crate::agent::message::FAILURE_REPLY;
use crate::agent::purpose::requires_websafe_check;
use crate::agent::{Request, SignPurpose, read_message, sign_response, write_reply};
use crate::prompt::BrokerRegistry;

pub const MAXIMUM_CONNECTIONS: usize = 128;
pub const MAXIMUM_PENDING_BROKERS: usize = 4;
pub const REGISTER_TIMEOUT: Duration = Duration::from_secs(5);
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

    fn serve(&self, mut stream: UnixStream, peer: Peer) {
        while let Ok(Some(message)) = read_message(&mut stream) {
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
        let Some(slot) = Slot::take(&self.connections, MAXIMUM_CONNECTIONS) else {
            log::warning(format_args!(
                "refused the agent connection of process {}: too many connections",
                peer.pid
            ));
            return;
        };
        let daemon = Arc::clone(self);
        let spawned = thread::Builder::new()
            .name("agent-client".into())
            .spawn(move || {
                let _slot = slot;
                daemon.serve(stream, peer);
            });
        if let Err(error) = spawned {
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
