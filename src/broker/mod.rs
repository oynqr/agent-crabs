pub mod dbus;
pub mod describe;
pub mod present;
pub mod sanitize;
pub mod tty;
pub mod window;

#[cfg(test)]
mod tests;

use std::collections::HashSet;
use std::io;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;

use crate::prompt::frame::{receive_frame, write_frame};
use crate::prompt::protocol::{
    BrokerMessage, DaemonMessage, Description, PROTOCOL_VERSION, Prompt, TicketUse,
};
use present::{Notifier, Presenter, Window};

pub const SOCKET_DIRECTORY: &str = "/run/agent-crabs";
pub const SOCKET_NAME: &str = "prompt.sock";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokerOptions {
    pub socket: Option<PathBuf>,
}

pub fn default_socket() -> io::Result<PathBuf> {
    let user = std::env::var("USER").map_err(|_| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "the USER variable is not set; give the socket with --socket",
        )
    })?;
    if user.is_empty() || user.contains('/') || user == "." || user == ".." {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the USER variable is not a valid user name",
        ));
    }
    Ok(PathBuf::from(SOCKET_DIRECTORY).join(user).join(SOCKET_NAME))
}

#[derive(Default)]
struct Ids {
    waiting: HashSet<u32>,
    closed: HashSet<u32>,
}

#[derive(Default)]
pub struct PromptState {
    ids: Mutex<Ids>,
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

    pub fn is_closed(&self, id: u32) -> bool {
        self.ids().closed.contains(&id)
    }

    fn finished(&self, id: u32) {
        let mut ids = self.ids();
        ids.waiting.remove(&id);
        ids.closed.remove(&id);
    }
}

pub struct Writer(Mutex<UnixStream>);

impl Writer {
    pub fn send(&self, message: &BrokerMessage) -> io::Result<()> {
        let mut stream = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        write_frame(&mut *stream, &message.encode())
    }
}

enum Work {
    Prompt(Box<Prompt>),
    TicketUsed(Box<TicketUse>),
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn present_all(work: &Receiver<Work>, presenter: &Presenter, state: &PromptState) {
    for item in work {
        match item {
            Work::Prompt(prompt) => {
                let id = prompt.id;
                presenter.present(&prompt, state);
                state.finished(id);
            }
            Work::TicketUsed(ticket) => presenter.ticket_used(&ticket),
        }
    }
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
        receive_frame(&mut reader)?.ok_or_else(|| invalid("the daemon closed the connection"))?;
    match DaemonMessage::decode(&hello.payload) {
        Ok(DaemonMessage::Hello {
            version: PROTOCOL_VERSION,
        }) => {}
        _ => {
            return Err(invalid(
                "the daemon did not start with a known hello message",
            ));
        }
    }
    let state = Arc::new(PromptState::default());
    let presenter = Presenter {
        window,
        notifier,
        writer: Arc::clone(&writer),
    };
    let (queue, work) = mpsc::channel();
    let presenter_state = Arc::clone(&state);
    let presentation = thread::Builder::new()
        .name("presentation".into())
        .spawn(move || present_all(&work, &presenter, &presenter_state))?;
    let result = read_messages(&mut reader, &writer, &state, &queue);
    drop(queue);
    let _ = reader.shutdown(std::net::Shutdown::Both);
    presentation
        .join()
        .map_err(|_| io::Error::other("the presentation thread stopped unexpectedly"))?;
    result
}

fn read_messages(
    reader: &mut UnixStream,
    writer: &Writer,
    state: &PromptState,
    queue: &mpsc::Sender<Work>,
) -> io::Result<()> {
    while let Some(frame) = receive_frame(reader)? {
        let message = DaemonMessage::decode(&frame.payload)
            .map_err(|_| invalid("the daemon sent a message with an unknown format"))?;
        match message {
            DaemonMessage::Describe { id } => {
                let description = frame.descriptors.first().map_or(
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
                if queue.send(Work::Prompt(prompt)).is_err() {
                    return Err(io::Error::other("the presentation thread stopped"));
                }
            }
            DaemonMessage::Close { id } => state.close(id),
            DaemonMessage::TicketUsed(ticket) => {
                if queue.send(Work::TicketUsed(ticket)).is_err() {
                    return Err(io::Error::other("the presentation thread stopped"));
                }
            }
            DaemonMessage::Hello { .. } => return Err(invalid("the daemon sent a second hello")),
        }
    }
    Ok(())
}

pub fn run(options: &BrokerOptions) -> io::Result<()> {
    let socket = match &options.socket {
        Some(socket) => socket.clone(),
        None => default_socket()?,
    };
    let stream = UnixStream::connect(&socket).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("cannot connect to {}: {error}", socket.display()),
        )
    })?;
    let bus = Arc::new(dbus::Bus::start()?);
    let environment = window::RecentEnvironment::new(Arc::clone(&bus));
    let window = window::ChildWindow::new(Arc::new(environment));
    serve(stream, Arc::new(window), bus)
}
