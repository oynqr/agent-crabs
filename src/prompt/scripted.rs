use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};

use super::frame::{receive_frame, write_frame};
use super::protocol::{BrokerMessage, DaemonMessage, PROTOCOL_VERSION};

pub struct Received {
    pub message: DaemonMessage,
    pub descriptors: Vec<OwnedFd>,
}

pub type Responder = Box<dyn FnMut(&Received) -> Vec<BrokerMessage> + Send>;

pub struct ScriptedBroker {
    received: Arc<Mutex<Vec<DaemonMessage>>>,
    writer: UnixStream,
    thread: Option<JoinHandle<io::Result<()>>>,
}

impl ScriptedBroker {
    pub fn start(mut stream: UnixStream, mut responder: Responder) -> io::Result<Self> {
        let hello = BrokerMessage::Hello {
            version: PROTOCOL_VERSION,
        };
        write_frame(&mut stream, &hello.encode())?;
        let writer = stream.try_clone()?;
        let received = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&received);
        let thread = thread::Builder::new()
            .name("scripted-broker".into())
            .spawn(move || -> io::Result<()> {
                let mut reply_stream = stream.try_clone()?;
                let mut greeted = false;
                while let Some(frame) = receive_frame(&mut stream)? {
                    let message = DaemonMessage::decode(&frame.payload)
                        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
                    if !greeted {
                        if message
                            != (DaemonMessage::Hello {
                                version: PROTOCOL_VERSION,
                            })
                        {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "the agent didn't start with a hello message",
                            ));
                        }
                        greeted = true;
                        continue;
                    }
                    let received = Received {
                        message,
                        descriptors: frame.descriptors,
                    };
                    let replies = responder(&received);
                    log.lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push(received.message);
                    for reply in replies {
                        write_frame(&mut reply_stream, &reply.encode())?;
                    }
                }
                Ok(())
            })?;
        Ok(Self {
            received,
            writer,
            thread: Some(thread),
        })
    }

    pub fn received(&self) -> Vec<DaemonMessage> {
        self.received
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn send(&mut self, message: &BrokerMessage) -> io::Result<()> {
        write_frame(&mut self.writer, &message.encode())
    }

    pub fn send_raw(&mut self, payload: &[u8]) -> io::Result<()> {
        write_frame(&mut self.writer, payload)
    }

    pub fn disconnect(mut self) -> io::Result<()> {
        self.writer.shutdown(std::net::Shutdown::Both)?;
        match self.thread.take().map(JoinHandle::join) {
            Some(Ok(result)) => result,
            Some(Err(_)) => Err(io::Error::other("the scripted broker thread panicked")),
            None => Ok(()),
        }
    }
}

impl Drop for ScriptedBroker {
    fn drop(&mut self) {
        let _ = self.writer.shutdown(std::net::Shutdown::Both);
    }
}
