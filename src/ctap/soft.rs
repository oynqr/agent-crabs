use std::collections::VecDeque;
use std::io;
use std::time::Instant;

use super::cbor::{self, Value};
use super::device::{STATUS_KEEPALIVE_CANCEL, Transport};
pub use super::emulator::SOFT_AAGUID;
use super::emulator::{Config, Emulator, STATUS_INVALID_COMMAND};
use super::hid::{self, BROADCAST_CHANNEL, Command, Packet, Reassembler};

pub const SOFT_CHANNEL: u32 = 0x1234_5678;
const HID_ERROR_CHANNEL_BUSY: u8 = 0x06;
const KEEPALIVE_USER_PRESENCE_NEEDED: u8 = 2;
const PROTOCOL_VERSION: u8 = 2;
const CAPABILITIES: u8 = 0x04 | 0x08;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Behaviour {
    #[default]
    Answer,
    KeepaliveThenAnswer(usize),
    WaitForTouch,
    Busy,
    Silent,
}

#[derive(Debug)]
pub struct SoftAuthenticator {
    pub behaviour: Behaviour,
    pub emulator: Emulator,
    reassembler: Reassembler,
    outgoing: VecDeque<Packet>,
    waiting: bool,
    pub cancel_count: usize,
    pub late_cancel_reply: bool,
    late_reply: bool,
}

impl Default for SoftAuthenticator {
    fn default() -> Self {
        Self::new(Behaviour::Answer)
    }
}

impl SoftAuthenticator {
    pub fn new(behaviour: Behaviour) -> Self {
        Self::with_config(behaviour, Config::default())
    }

    pub fn with_config(behaviour: Behaviour, config: Config) -> Self {
        Self {
            behaviour,
            emulator: Emulator::new(config),
            reassembler: Reassembler::default(),
            outgoing: VecDeque::new(),
            waiting: false,
            cancel_count: 0,
            late_cancel_reply: false,
            late_reply: false,
        }
    }

    fn reply(&mut self, channel: u32, command: Command, payload: &[u8]) {
        let packets = hid::fragment(channel, command, payload).expect("replies are small");
        self.outgoing.extend(packets);
    }

    fn reply_status(&mut self, status: u8, body: Option<&Value>) {
        let mut payload = vec![status];
        if let Some(body) = body {
            cbor::encode_into(body, &mut payload);
        }
        self.reply(SOFT_CHANNEL, Command::Cbor, &payload);
    }

    fn answer_cbor(&mut self, payload: &[u8]) {
        let Some((&command, parameters)) = payload.split_first() else {
            self.reply_status(STATUS_INVALID_COMMAND, None);
            return;
        };
        let (status, body) = self.emulator.handle(command, parameters);
        self.reply_status(status, body.as_ref());
    }

    fn handle(&mut self, channel: u32, message: &hid::Message) {
        if self.behaviour == Behaviour::Silent {
            return;
        }
        if channel == SOFT_CHANNEL && message.command != Command::Cancel && self.late_reply {
            self.late_reply = false;
            self.reply_status(STATUS_KEEPALIVE_CANCEL, None);
        }
        match (channel, message.command) {
            (BROADCAST_CHANNEL, Command::Init) => {
                let mut payload = message.payload.clone();
                payload.extend_from_slice(&SOFT_CHANNEL.to_be_bytes());
                payload.extend_from_slice(&[PROTOCOL_VERSION, 1, 0, 0, CAPABILITIES]);
                self.reply(BROADCAST_CHANNEL, Command::Init, &payload);
            }
            (SOFT_CHANNEL, Command::Init) => {
                let mut payload = message.payload.clone();
                payload.extend_from_slice(&SOFT_CHANNEL.to_be_bytes());
                payload.extend_from_slice(&[PROTOCOL_VERSION, 1, 0, 0, CAPABILITIES]);
                self.reply(SOFT_CHANNEL, Command::Init, &payload);
            }
            (SOFT_CHANNEL, Command::Ping) => {
                let payload = message.payload.clone();
                self.reply(SOFT_CHANNEL, Command::Ping, &payload);
            }
            (SOFT_CHANNEL, Command::Cancel) => {
                self.cancel_count += 1;
                if self.waiting {
                    self.waiting = false;
                    if self.late_cancel_reply {
                        self.late_reply = true;
                    } else {
                        self.reply_status(STATUS_KEEPALIVE_CANCEL, None);
                    }
                }
            }
            (SOFT_CHANNEL, Command::Cbor) => match self.behaviour {
                Behaviour::Answer => self.answer_cbor(&message.payload),
                Behaviour::KeepaliveThenAnswer(count) => {
                    for _ in 0..count {
                        self.reply(
                            SOFT_CHANNEL,
                            Command::Keepalive,
                            &[KEEPALIVE_USER_PRESENCE_NEEDED],
                        );
                    }
                    self.answer_cbor(&message.payload);
                }
                Behaviour::WaitForTouch => {
                    self.waiting = true;
                    self.reply(
                        SOFT_CHANNEL,
                        Command::Keepalive,
                        &[KEEPALIVE_USER_PRESENCE_NEEDED],
                    );
                }
                Behaviour::Busy => {
                    self.reply(SOFT_CHANNEL, Command::Error, &[HID_ERROR_CHANNEL_BUSY]);
                }
                Behaviour::Silent => {}
            },
            _ => {}
        }
    }
}

impl Transport for SoftAuthenticator {
    fn send(&mut self, packet: &Packet) -> io::Result<()> {
        let channel = u32::from_be_bytes(packet[..4].try_into().expect("four bytes"));
        let message = self
            .reassembler
            .push(channel, packet)
            .map_err(io::Error::other)?;
        if let Some(message) = message {
            self.handle(channel, &message);
        }
        Ok(())
    }

    fn receive(&mut self, deadline: Instant) -> io::Result<Option<Packet>> {
        if let Some(packet) = self.outgoing.pop_front() {
            return Ok(Some(packet));
        }
        if matches!(self.behaviour, Behaviour::Silent | Behaviour::WaitForTouch) {
            std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
        }
        Ok(None)
    }
}
