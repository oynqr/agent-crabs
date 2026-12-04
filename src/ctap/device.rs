use std::fmt;
use std::io;
use std::time::{Duration, Instant};

use super::cbor::{self, CborError, Value};
use super::hid::{self, BROADCAST_CHANNEL, Command, FramingError, Packet, Reassembler};

const NONCE_LENGTH: usize = 8;
const INIT_RESPONSE_LENGTH: usize = 17;
const CAPABILITY_CBOR: u8 = 0x04;
const KEEPALIVE_PROCESSING: u8 = 1;
const KEEPALIVE_USER_PRESENCE_NEEDED: u8 = 2;
const CANCEL_GRACE: Duration = Duration::from_millis(500);
const OBSERVER_INTERVAL: Duration = Duration::from_millis(100);
pub const STATUS_SUCCESS: u8 = 0x00;
pub const STATUS_KEEPALIVE_CANCEL: u8 = 0x2d;
pub const STATUS_ACTION_TIMEOUT: u8 = 0x2f;
pub const STATUS_USER_ACTION_TIMEOUT: u8 = 0x3a;
const HID_ERROR_CHANNEL_BUSY: u8 = 0x06;

pub trait Transport {
    fn send(&mut self, packet: &Packet) -> io::Result<()>;

    fn receive(&mut self, deadline: Instant) -> io::Result<Option<Packet>>;
}

#[derive(Debug)]
pub enum CtapError {
    Io(io::Error),
    Timeout,
    Cancelled,
    Busy,
    Hid(u8),
    Status(u8),
    Framing(FramingError),
    Cbor(CborError),
    Protocol(&'static str),
    NoCbor,
}

impl fmt::Display for CtapError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "the security key cannot be used: {error}"),
            Self::Timeout => formatter.write_str("the security key did not answer in time"),
            Self::Cancelled => formatter.write_str("the request was cancelled"),
            Self::Busy => formatter.write_str("the security key is busy with another program"),
            Self::Hid(code) => write!(formatter, "the security key sent the HID error {code:#04x}"),
            Self::Status(code) => write!(
                formatter,
                "the security key sent the CTAP error {code:#04x}"
            ),
            Self::Framing(error) => error.fmt(formatter),
            Self::Cbor(error) => error.fmt(formatter),
            Self::Protocol(message) => write!(
                formatter,
                "the security key did not obey the protocol: {message}"
            ),
            Self::NoCbor => formatter.write_str("the security key does not support CTAP2"),
        }
    }
}

impl std::error::Error for CtapError {}

impl From<io::Error> for CtapError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<FramingError> for CtapError {
    fn from(error: FramingError) -> Self {
        Self::Framing(error)
    }
}

impl From<CborError> for CtapError {
    fn from(error: CborError) -> Self {
        Self::Cbor(error)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Keepalive {
    Processing,
    UserPresenceNeeded,
}

pub trait Observer {
    fn keepalive(&mut self, _status: Keepalive) {}

    fn cancelled(&mut self) -> bool {
        false
    }
}

pub struct NoObserver;

impl Observer for NoObserver {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceVersion {
    pub protocol: u8,
    pub major: u8,
    pub minor: u8,
    pub build: u8,
    pub capabilities: u8,
}

#[derive(Debug)]
pub struct Device<T> {
    transport: T,
    channel: u32,
    version: DeviceVersion,
}

fn receive_message<T: Transport>(
    transport: &mut T,
    channel: u32,
    deadline: Instant,
) -> Result<Option<hid::Message>, CtapError> {
    let mut reassembler = Reassembler::default();
    while let Some(packet) = transport.receive(deadline)? {
        if let Some(message) = reassembler.push(channel, &packet)? {
            return Ok(Some(message));
        }
    }
    Ok(None)
}

fn send_message<T: Transport>(
    transport: &mut T,
    channel: u32,
    command: Command,
    payload: &[u8],
) -> Result<(), CtapError> {
    for packet in hid::fragment(channel, command, payload)? {
        transport.send(&packet)?;
    }
    Ok(())
}

fn hid_error(message: &hid::Message) -> CtapError {
    match message.payload.first() {
        Some(&HID_ERROR_CHANNEL_BUSY) => CtapError::Busy,
        Some(&code) => CtapError::Hid(code),
        None => CtapError::Protocol("an error message without a code"),
    }
}

impl<T: Transport> Device<T> {
    pub fn open(mut transport: T, deadline: Instant) -> Result<Self, CtapError> {
        let mut nonce = [0; NONCE_LENGTH];
        getrandom::fill(&mut nonce)
            .map_err(|error| CtapError::Io(io::Error::other(error.to_string())))?;
        send_message(&mut transport, BROADCAST_CHANNEL, Command::Init, &nonce)?;
        loop {
            let message = receive_message(&mut transport, BROADCAST_CHANNEL, deadline)?
                .ok_or(CtapError::Timeout)?;
            match message.command {
                Command::Init => {}
                Command::Error => return Err(hid_error(&message)),
                _ => continue,
            }
            let payload = &message.payload;
            if payload.len() < INIT_RESPONSE_LENGTH || payload[..NONCE_LENGTH] != nonce {
                continue;
            }
            let channel = u32::from_be_bytes(payload[8..12].try_into().expect("four bytes"));
            if channel == BROADCAST_CHANNEL || channel == 0 {
                return Err(CtapError::Protocol("the channel is not valid"));
            }
            let version = DeviceVersion {
                protocol: payload[12],
                major: payload[13],
                minor: payload[14],
                build: payload[15],
                capabilities: payload[16],
            };
            if version.capabilities & CAPABILITY_CBOR == 0 {
                return Err(CtapError::NoCbor);
            }
            return Ok(Self {
                transport,
                channel,
                version,
            });
        }
    }

    pub const fn version(&self) -> DeviceVersion {
        self.version
    }

    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    fn cancel(&mut self) -> Result<(), CtapError> {
        send_message(&mut self.transport, self.channel, Command::Cancel, &[])
    }

    fn finish_after_cancel(&mut self, result: CtapError) -> CtapError {
        let grace = Instant::now() + CANCEL_GRACE;
        while let Ok(Some(message)) = receive_message(&mut self.transport, self.channel, grace) {
            if message.command != Command::Keepalive {
                break;
            }
        }
        result
    }

    pub fn cbor(
        &mut self,
        command: u8,
        parameters: Option<&Value>,
        deadline: Instant,
        observer: &mut dyn Observer,
    ) -> Result<Option<Value>, CtapError> {
        let mut request = vec![command];
        if let Some(parameters) = parameters {
            cbor::encode_into(parameters, &mut request);
        }
        send_message(&mut self.transport, self.channel, Command::Cbor, &request)?;
        let mut reassembler = Reassembler::default();
        loop {
            if observer.cancelled() {
                self.cancel()?;
                return Err(self.finish_after_cancel(CtapError::Cancelled));
            }
            let poll_deadline = deadline.min(Instant::now() + OBSERVER_INTERVAL);
            let Some(packet) = self.transport.receive(poll_deadline)? else {
                if Instant::now() >= deadline {
                    self.cancel()?;
                    return Err(self.finish_after_cancel(CtapError::Timeout));
                }
                continue;
            };
            let Some(message) = reassembler.push(self.channel, &packet)? else {
                continue;
            };
            match message.command {
                Command::Keepalive => match message.payload.first() {
                    Some(&KEEPALIVE_PROCESSING) => observer.keepalive(Keepalive::Processing),
                    Some(&KEEPALIVE_USER_PRESENCE_NEEDED) => {
                        observer.keepalive(Keepalive::UserPresenceNeeded);
                    }
                    _ => {}
                },
                Command::Error => return Err(hid_error(&message)),
                Command::Cbor => {
                    let (&status, body) = message
                        .payload
                        .split_first()
                        .ok_or(CtapError::Protocol("an empty CBOR response"))?;
                    if status != STATUS_SUCCESS {
                        return Err(CtapError::Status(status));
                    }
                    if body.is_empty() {
                        return Ok(None);
                    }
                    return Ok(Some(cbor::decode(body)?));
                }
                _ => return Err(CtapError::Protocol("an unexpected response command")),
            }
        }
    }
}
