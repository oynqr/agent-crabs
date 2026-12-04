use std::collections::HashMap;
use std::fmt;
use std::io;
use std::net::Shutdown;
use std::os::fd::BorrowedFd;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TryRecvError};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::thread;
use std::time::{Duration, Instant};

use super::frame::{read_frame, send_frame_with_descriptor, write_frame};
use super::protocol::{
    Answer, BrokerMessage, DaemonMessage, Description, PROTOCOL_VERSION, Prompt, TicketUse,
};
use crate::wire::FormatError;

pub const DESCRIBE_TIMEOUT: Duration = Duration::from_millis(200);
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug)]
pub enum RegisterError {
    AlreadyRegistered,
    Io(io::Error),
    Format(FormatError),
    UnexpectedMessage,
    Version(u32),
}

impl fmt::Display for RegisterError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyRegistered => formatter.write_str("another prompt broker is registered"),
            Self::Io(error) => write!(formatter, "the prompt broker connection failed: {error}"),
            Self::Format(error) => write!(formatter, "the prompt broker sent bad data: {error}"),
            Self::UnexpectedMessage => {
                formatter.write_str("the prompt broker did not start with a hello message")
            }
            Self::Version(version) => {
                write!(
                    formatter,
                    "the prompt broker uses protocol version {version}"
                )
            }
        }
    }
}

impl std::error::Error for RegisterError {}

impl From<io::Error> for RegisterError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn remaining(deadline: Instant) -> Option<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|duration| !duration.is_zero())
}

struct Connection {
    writer: Mutex<UnixStream>,
    waiters: Mutex<HashMap<u32, SyncSender<BrokerMessage>>>,
    closed: AtomicBool,
}

impl Connection {
    fn expect(&self, id: u32) -> Receiver<BrokerMessage> {
        let (sender, receiver) = mpsc::sync_channel(1);
        lock(&self.waiters).insert(id, sender);
        receiver
    }

    fn forget(&self, id: u32) {
        lock(&self.waiters).remove(&id);
    }

    fn send(&self, message: &DaemonMessage, descriptor: Option<BorrowedFd<'_>>) -> io::Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::ErrorKind::NotConnected.into());
        }
        let payload = message.encode();
        let mut writer = lock(&self.writer);
        let result = match descriptor {
            Some(descriptor) => send_frame_with_descriptor(&mut writer, &payload, descriptor),
            None => write_frame(&mut *writer, &payload),
        };
        if result.is_err() {
            self.close(&writer);
        }
        result
    }

    fn close(&self, stream: &UnixStream) {
        self.closed.store(true, Ordering::Release);
        let _ = stream.shutdown(Shutdown::Both);
        lock(&self.waiters).clear();
    }

    fn deliver(&self, id: u32, message: BrokerMessage) {
        if let Some(sender) = lock(&self.waiters).remove(&id) {
            let _ = sender.try_send(message);
        }
    }
}

pub struct BrokerRegistry {
    current: Mutex<Option<Arc<Connection>>>,
    next_id: AtomicU32,
}

pub struct PendingPrompt {
    id: u32,
    connection: Option<Arc<Connection>>,
    receiver: Option<Receiver<BrokerMessage>>,
    finished: bool,
}

impl PendingPrompt {
    fn unavailable() -> Self {
        Self {
            id: 0,
            connection: None,
            receiver: None,
            finished: true,
        }
    }

    pub const fn id(&self) -> u32 {
        self.id
    }

    fn finish(&mut self, message: Result<BrokerMessage, ()>) -> Answer {
        self.finished = true;
        match message {
            Ok(BrokerMessage::Answer { answer, .. }) => answer,
            _ => Answer::Unavailable,
        }
    }

    pub fn try_answer(&mut self) -> Option<Answer> {
        if self.finished {
            return None;
        }
        let receiver = self.receiver.as_ref()?;
        match receiver.try_recv() {
            Ok(message) => Some(self.finish(Ok(message))),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => Some(self.finish(Err(()))),
        }
    }

    pub fn wait(mut self, deadline: Instant) -> Answer {
        let Some(receiver) = self.receiver.take() else {
            return Answer::Unavailable;
        };
        let result = match remaining(deadline) {
            Some(timeout) => receiver.recv_timeout(timeout),
            None => Err(RecvTimeoutError::Timeout),
        };
        match result {
            Ok(message) => self.finish(Ok(message)),
            Err(RecvTimeoutError::Disconnected) => self.finish(Err(())),
            Err(RecvTimeoutError::Timeout) => Answer::Cancelled,
        }
    }
}

impl Drop for PendingPrompt {
    fn drop(&mut self) {
        if let Some(connection) = &self.connection {
            connection.forget(self.id);
            if !self.finished {
                let _ = connection.send(&DaemonMessage::Close { id: self.id }, None);
            }
        }
    }
}

impl fmt::Debug for PendingPrompt {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PendingPrompt")
            .field("id", &self.id)
            .field("finished", &self.finished)
            .finish_non_exhaustive()
    }
}

impl BrokerRegistry {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            current: Mutex::new(None),
            next_id: AtomicU32::new(1),
        })
    }

    fn connection(&self) -> Option<Arc<Connection>> {
        lock(&self.current)
            .as_ref()
            .filter(|connection| !connection.closed.load(Ordering::Acquire))
            .cloned()
    }

    pub fn is_registered(&self) -> bool {
        self.connection().is_some()
    }

    fn next_id(&self) -> u32 {
        loop {
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            if id != 0 {
                return id;
            }
        }
    }

    pub fn register(
        self: &Arc<Self>,
        mut stream: UnixStream,
        deadline: Instant,
    ) -> Result<(), RegisterError> {
        if self.is_registered() {
            return Err(RegisterError::AlreadyRegistered);
        }
        let timeout = remaining(deadline).ok_or(io::Error::from(io::ErrorKind::TimedOut))?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(WRITE_TIMEOUT))?;
        let hello =
            read_frame(&mut stream)?.ok_or(io::Error::from(io::ErrorKind::UnexpectedEof))?;
        match BrokerMessage::decode(&hello).map_err(RegisterError::Format)? {
            BrokerMessage::Hello {
                version: PROTOCOL_VERSION,
            } => {}
            BrokerMessage::Hello { version } => return Err(RegisterError::Version(version)),
            _ => return Err(RegisterError::UnexpectedMessage),
        }
        stream.set_read_timeout(None)?;
        let reader = stream.try_clone()?;
        let connection = Arc::new(Connection {
            writer: Mutex::new(stream),
            waiters: Mutex::new(HashMap::new()),
            closed: AtomicBool::new(false),
        });
        {
            let mut current = lock(&self.current);
            if current
                .as_ref()
                .is_some_and(|existing| !existing.closed.load(Ordering::Acquire))
            {
                return Err(RegisterError::AlreadyRegistered);
            }
            connection.send(
                &DaemonMessage::Hello {
                    version: PROTOCOL_VERSION,
                },
                None,
            )?;
            *current = Some(Arc::clone(&connection));
        }
        let registry = Arc::downgrade(self);
        thread::Builder::new()
            .name("prompt-broker".into())
            .spawn(move || read_answers(&registry, &connection, reader))?;
        Ok(())
    }

    pub fn open_prompt(&self, mut prompt: Prompt) -> PendingPrompt {
        let Some(connection) = self.connection() else {
            return PendingPrompt::unavailable();
        };
        let id = self.next_id();
        prompt.id = id;
        let receiver = connection.expect(id);
        if connection
            .send(&DaemonMessage::Prompt(Box::new(prompt)), None)
            .is_err()
        {
            connection.forget(id);
            return PendingPrompt::unavailable();
        }
        PendingPrompt {
            id,
            connection: Some(connection),
            receiver: Some(receiver),
            finished: false,
        }
    }

    pub fn prompt(&self, prompt: Prompt, deadline: Instant) -> Answer {
        self.open_prompt(prompt).wait(deadline)
    }

    pub fn describe(&self, peer: BorrowedFd<'_>, deadline: Instant) -> Option<Description> {
        let connection = self.connection()?;
        let id = self.next_id();
        let deadline = deadline.min(Instant::now() + DESCRIBE_TIMEOUT);
        let receiver = connection.expect(id);
        if connection
            .send(&DaemonMessage::Describe { id }, Some(peer))
            .is_err()
        {
            connection.forget(id);
            return None;
        }
        let result = remaining(deadline).map(|timeout| receiver.recv_timeout(timeout));
        connection.forget(id);
        match result {
            Some(Ok(BrokerMessage::Description(description))) => Some(description),
            _ => None,
        }
    }

    pub fn ticket_used(&self, ticket: TicketUse) {
        if let Some(connection) = self.connection() {
            let _ = connection.send(&DaemonMessage::TicketUsed(Box::new(ticket)), None);
        }
    }

    fn unregister(&self, connection: &Arc<Connection>) {
        let mut current = lock(&self.current);
        if current
            .as_ref()
            .is_some_and(|existing| Arc::ptr_eq(existing, connection))
        {
            *current = None;
        }
    }
}

impl fmt::Debug for BrokerRegistry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BrokerRegistry")
            .field("registered", &self.is_registered())
            .finish_non_exhaustive()
    }
}

fn read_answers(
    registry: &Weak<BrokerRegistry>,
    connection: &Arc<Connection>,
    mut reader: UnixStream,
) {
    loop {
        let Ok(Some(payload)) = read_frame(&mut reader) else {
            break;
        };
        match BrokerMessage::decode(&payload) {
            Ok(BrokerMessage::Answer { id, answer }) => {
                connection.deliver(id, BrokerMessage::Answer { id, answer });
            }
            Ok(BrokerMessage::Description(description)) => {
                connection.deliver(description.id, BrokerMessage::Description(description));
            }
            Ok(BrokerMessage::Hello { .. }) | Err(_) => break,
        }
    }
    connection.close(&reader);
    if let Some(registry) = registry.upgrade() {
        registry.unregister(connection);
    }
}
