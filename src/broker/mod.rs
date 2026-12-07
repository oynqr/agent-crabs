pub mod dbus;
pub mod describe;
pub(crate) mod kwin;
pub mod notices;
pub mod present;
pub mod sanitize;
pub mod tty;
pub mod window;

#[cfg(test)]
mod notices_tests;
#[cfg(test)]
mod tests;

use std::collections::HashSet;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use clap::{Args, ValueHint};
use rustix::process::{DumpableBehavior, set_dumpable_behavior};

use crate::log;
use crate::prompt::frame::{ReceivedFrame, receive_frame, write_frame};
use crate::prompt::protocol::{
    BrokerMessage, DaemonMessage, Description, PROTOCOL_VERSION, Prompt,
};
use notices::{Coalescer, Notice};
use present::{Notifier, Presenter, Window};

pub(crate) const SOCKET_DIRECTORY: &str = "/run/agent-crabs";
pub const SOCKET_NAME: &str = "prompt.sock";
pub(crate) const AGENT_SOCKET_FILE_NAME: &str = "agent.sock";
pub(crate) const FIRST_RETRY_DELAY: Duration = Duration::from_millis(100);
pub(crate) const MAXIMUM_RETRY_DELAY: Duration = Duration::from_secs(10);
pub(crate) const STABLE_CONNECTION: Duration = Duration::from_secs(30);
const RETRY_FACTOR: u32 = 2;

const PROMPT_SOCKET_HELP: &str = "Connect to the prompt socket of the agent at this path. The \
                                  default is /run/agent-crabs/<user>/prompt.sock, where <user> is \
                                  the value of USER.";

#[derive(Debug, Clone, PartialEq, Eq, Args)]
pub struct BrokerOptions {
    #[arg(
        long,
        value_name = "path",
        value_hint = ValueHint::AnyPath,
        allow_hyphen_values = true,
        help = PROMPT_SOCKET_HELP
    )]
    pub socket: Option<PathBuf>,
}

pub(crate) fn default_socket() -> io::Result<PathBuf> {
    let user = std::env::var("USER").map_err(|_| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "The USER variable isn't set. Specify the socket with --socket.",
        )
    })?;
    user_socket(&user, SOCKET_NAME).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "The USER variable isn't a valid user name.",
        )
    })
}

pub(crate) fn user_socket(user: &str, name: &str) -> Option<PathBuf> {
    if user.is_empty() || user.contains('/') || user == "." || user == ".." {
        return None;
    }
    Some(PathBuf::from(SOCKET_DIRECTORY).join(user).join(name))
}

#[derive(Default)]
struct Ids {
    waiting: HashSet<u32>,
    closed: HashSet<u32>,
}

#[derive(Default)]
pub(crate) struct PromptState {
    ids: Mutex<Ids>,
    disconnected: AtomicBool,
}

impl PromptState {
    fn ids(&self) -> MutexGuard<'_, Ids> {
        self.ids.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn queued(&self, id: u32) {
        self.ids().waiting.insert(id);
    }

    fn close(&self, id: u32) {
        let mut ids = self.ids();
        if ids.waiting.contains(&id) {
            ids.closed.insert(id);
        }
    }

    pub(crate) fn is_closed(&self, id: u32) -> bool {
        self.disconnected.load(Ordering::Acquire) || self.ids().closed.contains(&id)
    }

    fn finished(&self, id: u32) {
        let mut ids = self.ids();
        ids.waiting.remove(&id);
        ids.closed.remove(&id);
    }

    fn disconnect(&self) {
        self.disconnected.store(true, Ordering::Release);
    }
}

pub struct Writer(pub Mutex<UnixStream>);

impl Writer {
    pub fn send(&self, message: &BrokerMessage) -> io::Result<()> {
        let mut stream = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        write_frame(&mut *stream, &message.encode())
    }
}

pub(crate) struct QueuedPrompt {
    pub prompt: Box<Prompt>,
    pub pidfd: Option<OwnedFd>,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn present_all(work: &Receiver<QueuedPrompt>, presenter: &Presenter, state: &PromptState) {
    for queued in work {
        let id = queued.prompt.id;
        presenter.present(&queued.prompt, queued.pidfd.as_ref(), state);
        state.finished(id);
    }
}

fn announce_all(notices: &Receiver<Notice>, presenter: &Presenter) {
    let mut coalescer = Coalescer::default();
    let mut shown = |notice: &Notice, count, replaces| presenter.announce(notice, count, replaces);
    loop {
        let received = match coalescer.next_deadline() {
            Some(deadline) => {
                notices.recv_timeout(deadline.saturating_duration_since(Instant::now()))
            }
            None => notices.recv().map_err(|_| RecvTimeoutError::Disconnected),
        };
        let now = Instant::now();
        match received {
            Ok(notice) => coalescer.receive(notice, now, &mut shown),
            Err(RecvTimeoutError::Timeout) => coalescer.tick(now, &mut shown),
            Err(RecvTimeoutError::Disconnected) => {
                coalescer.finish(now, &mut shown);
                return;
            }
        }
    }
}

pub(crate) fn harden() -> io::Result<()> {
    set_dumpable_behavior(DumpableBehavior::NotDumpable).map_err(io::Error::from)
}

pub fn serve(
    stream: UnixStream,
    window: Arc<dyn Window>,
    notifier: Arc<dyn Notifier>,
) -> io::Result<()> {
    let mut reader = stream.try_clone()?;
    let writer = Arc::new(Writer(Mutex::new(stream)));
    writer.send(&BrokerMessage::Hello {
        version: PROTOCOL_VERSION,
    })?;
    let hello =
        receive_frame(&mut reader)?.ok_or_else(|| invalid("the agent closed the connection"))?;
    match DaemonMessage::decode(&hello.payload) {
        Ok(DaemonMessage::Hello {
            version: PROTOCOL_VERSION,
        }) => {}
        _ => {
            return Err(invalid("the agent didn't start with a known hello message"));
        }
    }
    let state = Arc::new(PromptState::default());
    let presenter = Arc::new(Presenter::new(window, notifier, Arc::clone(&writer)));
    let (queue, work) = mpsc::channel();
    let (notices, received_notices) = mpsc::channel();
    let presentation_state = Arc::clone(&state);
    let presentation_presenter = Arc::clone(&presenter);
    let presentation = thread::Builder::new()
        .name("presentation".into())
        .spawn(move || present_all(&work, &presentation_presenter, &presentation_state))?;
    let announcer = thread::Builder::new()
        .name("notices".into())
        .spawn(move || announce_all(&received_notices, &presenter))?;
    let result = read_messages(&mut reader, &writer, &state, &queue, &notices);
    state.disconnect();
    drop(queue);
    drop(notices);
    let _ = reader.shutdown(std::net::Shutdown::Both);
    let presentation_ended = presentation.join().is_ok();
    let announcer_ended = announcer.join().is_ok();
    if !(presentation_ended && announcer_ended) {
        return Err(io::Error::other(
            "a thread of the prompt service stopped unexpectedly",
        ));
    }
    result
}

fn read_messages(
    reader: &mut UnixStream,
    writer: &Writer,
    state: &PromptState,
    queue: &Sender<QueuedPrompt>,
    notices: &Sender<Notice>,
) -> io::Result<()> {
    while let Some(ReceivedFrame {
        payload,
        descriptors,
    }) = receive_frame(reader)?
    {
        let message = DaemonMessage::decode(&payload)
            .map_err(|_| invalid("the agent sent a message with an unknown format"))?;
        let descriptor = descriptors.into_iter().next();
        match message {
            DaemonMessage::Describe { id } => {
                let description = descriptor.as_ref().map_or(
                    Description {
                        id,
                        exe: None,
                        display: false,
                        tty_ok: false,
                    },
                    |pidfd| describe::describe(id, pidfd),
                );
                writer.send(&BrokerMessage::Description(description))?;
            }
            DaemonMessage::Prompt(prompt) => {
                state.queued(prompt.id);
                let queued = QueuedPrompt {
                    prompt,
                    pidfd: descriptor,
                };
                if queue.send(queued).is_err() {
                    return Err(io::Error::other("the presentation thread stopped"));
                }
            }
            DaemonMessage::Close { id } => state.close(id),
            DaemonMessage::TicketUsed(ticket) => {
                if notices.send(Notice::TicketUsed(ticket)).is_err() {
                    return Err(io::Error::other("the notice thread stopped"));
                }
            }
            DaemonMessage::DeviceMissing(prompt) => {
                if notices.send(Notice::DeviceMissing(prompt)).is_err() {
                    return Err(io::Error::other("the notice thread stopped"));
                }
            }
            DaemonMessage::Queued(prompt) => {
                if notices.send(Notice::Queued(prompt)).is_err() {
                    return Err(io::Error::other("the notice thread stopped"));
                }
            }
            DaemonMessage::Hello { .. } => return Err(invalid("the agent sent a second hello")),
        }
    }
    Ok(())
}

#[derive(Default)]
pub(crate) struct Reports {
    last: Option<String>,
}

impl Reports {
    pub(crate) fn is_new(&mut self, report: &str, after_stable_connection: bool) -> bool {
        if after_stable_connection {
            self.last = None;
        }
        if self.last.as_deref() == Some(report) {
            return false;
        }
        self.last = Some(report.to_owned());
        true
    }
}

pub(crate) fn serve_forever(
    connect: &mut dyn FnMut() -> io::Result<UnixStream>,
    window: &Arc<dyn Window>,
    notifier: &Arc<dyn Notifier>,
) -> ! {
    let mut delay = FIRST_RETRY_DELAY;
    let mut reports = Reports::default();
    loop {
        let started = Instant::now();
        let report = match connect()
            .and_then(|stream| serve(stream, Arc::clone(window), Arc::clone(notifier)))
        {
            Ok(()) => "the agent closed the prompt connection".to_owned(),
            Err(error) => format!("the prompt connection failed: {error}"),
        };
        let stable = started.elapsed() >= STABLE_CONNECTION;
        if stable {
            delay = FIRST_RETRY_DELAY;
        }
        if reports.is_new(&report, stable) {
            log::warning(format_args!("{report}"));
        }
        thread::sleep(delay);
        delay = (delay * RETRY_FACTOR).min(MAXIMUM_RETRY_DELAY);
    }
}

pub fn run(options: &BrokerOptions) -> io::Result<()> {
    harden()?;
    let socket = match &options.socket {
        Some(socket) => socket.clone(),
        None => default_socket()?,
    };
    let bus = Arc::new(dbus::Bus::start()?);
    let environment = window::RecentEnvironment::new(Arc::clone(&bus));
    let activator: Arc<dyn kwin::Activator> = match kwin::script_directory() {
        Some(directory) => Arc::new(kwin::KwinActivator::new(directory, Arc::clone(&bus))),
        None => Arc::new(kwin::NoActivator),
    };
    let window: Arc<dyn Window> =
        Arc::new(window::ChildWindow::new(Arc::new(environment), activator));
    let notifier: Arc<dyn Notifier> = bus;
    serve_forever(
        &mut || {
            UnixStream::connect(&socket).map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!(
                        "can't connect to {}: {}",
                        socket.display(),
                        crate::storage::reason(&error)
                    ),
                )
            })
        },
        &window,
        &notifier,
    )
}
