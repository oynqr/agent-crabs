use std::collections::HashMap;
use std::fmt;
use std::io::{self, Read};
use std::net::Shutdown;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, SyncSender, TryRecvError};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::thread;
use std::time::{Duration, Instant};

pub(crate) use super::frame::WRITE_TIMEOUT;
use super::frame::{MAXIMUM_FRAME_LENGTH, read_frame, send_frame_before};
use super::protocol::{
    Answer, BrokerMessage, DaemonMessage, Description, PROTOCOL_VERSION, Prompt, TicketUse,
};
use crate::wire::FormatError;

pub(crate) const DESCRIBE_TIMEOUT: Duration = Duration::from_millis(200);
pub(crate) const QUEUE_LENGTH: usize = 64;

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
            Self::AlreadyRegistered => formatter.write_str("another prompt service is registered"),
            Self::Io(error) => write!(formatter, "the prompt service connection failed: {error}"),
            Self::Format(error) => write!(formatter, "the prompt service sent bad data: {error}"),
            Self::UnexpectedMessage => {
                formatter.write_str("the prompt service didn't start with a hello message")
            }
            Self::Version(version) => {
                write!(
                    formatter,
                    "the prompt service uses protocol version {version}, but the agent uses version {PROTOCOL_VERSION}"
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

pub fn remaining(deadline: Instant) -> Option<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|duration| !duration.is_zero())
}

pub(crate) struct DeadlineReader<'a> {
    pub stream: &'a UnixStream,
    pub deadline: Instant,
}

impl Read for DeadlineReader<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let timeout = remaining(self.deadline).ok_or(io::ErrorKind::TimedOut)?;
        self.stream.set_read_timeout(Some(timeout))?;
        let mut stream = self.stream;
        stream.read(buffer)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Expected {
    Answer,
    Description,
}

impl Expected {
    const fn matches(self, message: &BrokerMessage) -> bool {
        matches!(
            (self, message),
            (Self::Answer, BrokerMessage::Answer { .. })
                | (Self::Description, BrokerMessage::Description(_))
        )
    }
}

struct Outgoing {
    payload: Vec<u8>,
    descriptor: Option<OwnedFd>,
    counted: bool,
}

struct Connection {
    queue: Sender<Outgoing>,
    queued: Arc<AtomicUsize>,
    control: UnixStream,
    waiters: Mutex<HashMap<u32, (Expected, SyncSender<BrokerMessage>)>>,
    closed: AtomicBool,
}

impl Connection {
    fn expect(&self, ids: &AtomicU32, expected: Expected) -> (u32, Receiver<BrokerMessage>) {
        let (sender, receiver) = mpsc::sync_channel(1);
        let mut waiters = lock(&self.waiters);
        loop {
            let id = ids.fetch_add(1, Ordering::Relaxed);
            if id != 0 && !waiters.contains_key(&id) {
                waiters.insert(id, (expected, sender));
                return (id, receiver);
            }
        }
    }

    fn forget(&self, id: u32) {
        lock(&self.waiters).remove(&id);
    }

    fn send(&self, message: &DaemonMessage, descriptor: Option<BorrowedFd<'_>>) -> io::Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::ErrorKind::NotConnected.into());
        }
        let payload = message.encode();
        if payload.len() > MAXIMUM_FRAME_LENGTH {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the prompt message is too long",
            ));
        }
        let descriptor = descriptor
            .map(|descriptor| descriptor.try_clone_to_owned())
            .transpose()?;
        let counted = !matches!(message, DaemonMessage::Close { .. });
        if counted
            && self
                .queued
                .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                    (count < QUEUE_LENGTH).then_some(count + 1)
                })
                .is_err()
        {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let outgoing = Outgoing {
            payload,
            descriptor,
            counted,
        };
        if self.queue.send(outgoing).is_err() {
            if counted {
                self.queued.fetch_sub(1, Ordering::AcqRel);
            }
            return Err(io::ErrorKind::NotConnected.into());
        }
        Ok(())
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        let _ = self.control.shutdown(Shutdown::Both);
        lock(&self.waiters).clear();
    }

    fn deliver(&self, id: u32, message: BrokerMessage) {
        let mut waiters = lock(&self.waiters);
        if waiters
            .get(&id)
            .is_some_and(|(expected, _)| expected.matches(&message))
            && let Some((_, sender)) = waiters.remove(&id)
        {
            let _ = sender.try_send(message);
        }
    }
}

fn write_messages(receiver: &Receiver<Outgoing>, queued: &AtomicUsize, mut stream: UnixStream) {
    while let Ok(outgoing) = receiver.recv() {
        let deadline = Instant::now() + WRITE_TIMEOUT;
        let result = send_frame_before(
            &mut stream,
            &outgoing.payload,
            outgoing.descriptor.as_ref().map(OwnedFd::as_fd),
            deadline,
        );
        if outgoing.counted {
            queued.fetch_sub(1, Ordering::AcqRel);
        }
        if result.is_err() {
            let _ = stream.shutdown(Shutdown::Both);
            break;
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

    pub(crate) fn try_answer(&mut self) -> Option<Answer> {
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

    pub fn answer_before(&mut self, deadline: Instant) -> Option<Answer> {
        let Some(receiver) = self.receiver.as_ref().filter(|_| !self.finished) else {
            if let Some(timeout) = remaining(deadline) {
                thread::sleep(timeout);
            }
            return None;
        };
        let result = match remaining(deadline) {
            Some(timeout) => receiver.recv_timeout(timeout),
            None => receiver.try_recv().map_err(|error| match error {
                TryRecvError::Empty => RecvTimeoutError::Timeout,
                TryRecvError::Disconnected => RecvTimeoutError::Disconnected,
            }),
        };
        match result {
            Ok(message) => Some(self.finish(Ok(message))),
            Err(RecvTimeoutError::Disconnected) => Some(self.finish(Err(()))),
            Err(RecvTimeoutError::Timeout) => None,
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

    pub(crate) fn is_registered(&self) -> bool {
        self.connection().is_some()
    }

    pub fn register(
        self: &Arc<Self>,
        mut stream: UnixStream,
        deadline: Instant,
    ) -> Result<(), RegisterError> {
        if self.is_registered() {
            return Err(RegisterError::AlreadyRegistered);
        }
        let hello = read_frame(&mut DeadlineReader {
            stream: &stream,
            deadline,
        })?
        .ok_or(io::Error::from(io::ErrorKind::UnexpectedEof))?;
        match BrokerMessage::decode(&hello).map_err(RegisterError::Format)? {
            BrokerMessage::Hello {
                version: PROTOCOL_VERSION,
            } => {}
            BrokerMessage::Hello { version } => {
                let hello = DaemonMessage::Hello {
                    version: PROTOCOL_VERSION,
                };
                let _ = send_frame_before(&mut stream, &hello.encode(), None, deadline);
                return Err(RegisterError::Version(version));
            }
            _ => return Err(RegisterError::UnexpectedMessage),
        }
        stream.set_read_timeout(None)?;
        let reader = stream.try_clone()?;
        let control = stream.try_clone()?;
        let (queue, outgoing) = mpsc::channel();
        let queued = Arc::new(AtomicUsize::new(0));
        let writer_queued = Arc::clone(&queued);
        let connection = Arc::new(Connection {
            queue,
            queued,
            control,
            waiters: Mutex::new(HashMap::new()),
            closed: AtomicBool::new(false),
        });
        thread::Builder::new()
            .name("prompt-writer".into())
            .spawn(move || write_messages(&outgoing, &writer_queued, stream))?;
        {
            let mut current = lock(&self.current);
            if current
                .as_ref()
                .is_some_and(|existing| !existing.closed.load(Ordering::Acquire))
            {
                connection.close();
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
        let reader_connection = Arc::clone(&connection);
        if let Err(error) = thread::Builder::new()
            .name("prompt-reader".into())
            .spawn(move || read_answers(&registry, &reader_connection, reader))
        {
            connection.close();
            self.unregister(&connection);
            return Err(error.into());
        }
        Ok(())
    }

    pub fn open_prompt(&self, prompt: Prompt) -> PendingPrompt {
        self.open_prompt_for(prompt, None)
    }

    pub(crate) fn open_prompt_for(
        &self,
        mut prompt: Prompt,
        requester: Option<BorrowedFd<'_>>,
    ) -> PendingPrompt {
        let Some(connection) = self.connection() else {
            return PendingPrompt::unavailable();
        };
        let (id, receiver) = connection.expect(&self.next_id, Expected::Answer);
        prompt.id = id;
        if connection
            .send(&DaemonMessage::Prompt(Box::new(prompt)), requester)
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
        let deadline = deadline.min(Instant::now() + DESCRIBE_TIMEOUT);
        let connection = self.connection()?;
        let (id, receiver) = connection.expect(&self.next_id, Expected::Description);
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

    pub(crate) fn device_missing(&self, prompt: Prompt) {
        if let Some(connection) = self.connection() {
            let _ = connection.send(&DaemonMessage::DeviceMissing(Box::new(prompt)), None);
        }
    }

    pub(crate) fn queued(&self, prompt: Prompt) {
        if let Some(connection) = self.connection() {
            let _ = connection.send(&DaemonMessage::Queued(Box::new(prompt)), None);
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
    connection.close();
    if let Some(registry) = registry.upgrade() {
        registry.unregister(connection);
    }
}
