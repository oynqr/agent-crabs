use std::collections::VecDeque;
use std::io;
use std::time::Instant;

use super::cbor::{self, Value};
use super::device::{STATUS_KEEPALIVE_CANCEL, STATUS_SUCCESS, Transport};
use super::hid::{self, BROADCAST_CHANNEL, Command, Packet, Reassembler};
use super::info::{AAGUID_LENGTH, COMMAND_GET_INFO};

pub const SOFT_AAGUID: [u8; AAGUID_LENGTH] = *b"agent-crabs-soft";
pub const SOFT_CHANNEL: u32 = 0x1234_5678;
const STATUS_INVALID_COMMAND: u8 = 0x01;
const STATUS_INVALID_CBOR: u8 = 0x12;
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
    pub info: Value,
    reassembler: Reassembler,
    outgoing: VecDeque<Packet>,
    waiting: bool,
    pub cancel_count: usize,
}

impl Default for SoftAuthenticator {
    fn default() -> Self {
        Self::new(Behaviour::Answer)
    }
}

fn texts(items: &[&str]) -> Value {
    Value::Array(items.iter().map(|item| Value::text(item)).collect())
}

impl SoftAuthenticator {
    pub fn new(behaviour: Behaviour) -> Self {
        Self {
            behaviour,
            info: Value::Map(vec![
                (Value::Unsigned(1), texts(&["FIDO_2_0", "FIDO_2_1"])),
                (Value::Unsigned(2), texts(&["credProtect", "hmac-secret"])),
                (Value::Unsigned(3), Value::Bytes(SOFT_AAGUID.to_vec())),
                (
                    Value::Unsigned(4),
                    Value::Map(vec![
                        (Value::text("rk"), Value::Bool(false)),
                        (Value::text("up"), Value::Bool(true)),
                        (Value::text("clientPin"), Value::Bool(false)),
                    ]),
                ),
                (Value::Unsigned(5), Value::Unsigned(1200)),
                (Value::Unsigned(6), Value::Array(vec![Value::Unsigned(2)])),
            ]),
            reassembler: Reassembler::default(),
            outgoing: VecDeque::new(),
            waiting: false,
            cancel_count: 0,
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
        if !parameters.is_empty() && cbor::decode(parameters).is_err() {
            self.reply_status(STATUS_INVALID_CBOR, None);
            return;
        }
        if command == COMMAND_GET_INFO {
            let info = self.info.clone();
            self.reply_status(STATUS_SUCCESS, Some(&info));
        } else {
            self.reply_status(STATUS_INVALID_COMMAND, None);
        }
    }

    fn handle(&mut self, channel: u32, message: &hid::Message) {
        if self.behaviour == Behaviour::Silent {
            return;
        }
        match (channel, message.command) {
            (BROADCAST_CHANNEL, Command::Init) => {
                let mut payload = message.payload.clone();
                payload.extend_from_slice(&SOFT_CHANNEL.to_be_bytes());
                payload.extend_from_slice(&[PROTOCOL_VERSION, 1, 0, 0, CAPABILITIES]);
                self.reply(BROADCAST_CHANNEL, Command::Init, &payload);
            }
            (SOFT_CHANNEL, Command::Ping) => {
                let payload = message.payload.clone();
                self.reply(SOFT_CHANNEL, Command::Ping, &payload);
            }
            (SOFT_CHANNEL, Command::Cancel) => {
                self.cancel_count += 1;
                if self.waiting {
                    self.waiting = false;
                    self.reply_status(STATUS_KEEPALIVE_CANCEL, None);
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
