use std::fmt;
use std::io;
use std::time::{Duration, Instant};

use super::cbor::{self, CborError, Value};
use super::hid::{self, BROADCAST_CHANNEL, Command, FramingError, Packet, Reassembler};
use crate::storage::reason;

const NONCE_LENGTH: usize = 8;
const INIT_RESPONSE_LENGTH: usize = 17;
const CAPABILITY_CBOR: u8 = 0x04;
const KEEPALIVE_PROCESSING: u8 = 1;
const KEEPALIVE_USER_PRESENCE_NEEDED: u8 = 2;
const CANCEL_GRACE: Duration = Duration::from_millis(500);
const OBSERVER_INTERVAL: Duration = Duration::from_millis(100);
pub(crate) const STATUS_SUCCESS: u8 = 0x00;
#[cfg(any(test, feature = "soft-authenticator"))]
pub(crate) const STATUS_KEEPALIVE_CANCEL: u8 = 0x2d;
pub(crate) const STATUS_ACTION_TIMEOUT: u8 = 0x2f;
pub(crate) const STATUS_USER_ACTION_TIMEOUT: u8 = 0x3a;
pub(crate) const STATUS_UNSUPPORTED_EXTENSION: u8 = 0x16;
pub(crate) const STATUS_CREDENTIAL_EXCLUDED: u8 = 0x19;
pub(crate) const STATUS_UNSUPPORTED_ALGORITHM: u8 = 0x26;
pub(crate) const STATUS_OPERATION_DENIED: u8 = 0x27;
pub(crate) const STATUS_UNSUPPORTED_OPTION: u8 = 0x2b;
pub(crate) const STATUS_NO_CREDENTIALS: u8 = 0x2e;
pub const STATUS_PIN_INVALID: u8 = 0x31;
pub(crate) const STATUS_PIN_BLOCKED: u8 = 0x32;
pub(crate) const STATUS_PIN_AUTH_INVALID: u8 = 0x33;
pub(crate) const STATUS_PIN_AUTH_BLOCKED: u8 = 0x34;
pub(crate) const STATUS_PIN_NOT_SET: u8 = 0x35;
pub(crate) const STATUS_PIN_REQUIRED: u8 = 0x36;
pub(crate) const STATUS_PIN_POLICY_VIOLATION: u8 = 0x37;
pub(crate) const STATUS_UV_BLOCKED: u8 = 0x3c;
pub(crate) const STATUS_UV_INVALID: u8 = 0x3f;
const HID_ERROR_CHANNEL_BUSY: u8 = 0x06;

pub trait Transport {
    fn send(&mut self, packet: &Packet) -> io::Result<()>;

    fn receive(&mut self, deadline: Instant) -> io::Result<Option<Packet>>;
}

impl<T: Transport + ?Sized> Transport for Box<T> {
    fn send(&mut self, packet: &Packet) -> io::Result<()> {
        (**self).send(packet)
    }

    fn receive(&mut self, deadline: Instant) -> io::Result<Option<Packet>> {
        (**self).receive(deadline)
    }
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
            Self::Io(error) => write!(
                formatter,
                "the security key can't be used: {}",
                reason(error)
            ),
            Self::Timeout => formatter.write_str("the security key didn't answer in time"),
            Self::Cancelled => formatter.write_str("the request was canceled"),
            Self::Busy => formatter.write_str("the security key is busy with another program"),
            Self::Hid(code) => write!(formatter, "the security key sent the HID error {code:#04x}"),
            Self::Status(code) => match status_message(*code) {
                Some(message) => formatter.write_str(message),
                None => write!(
                    formatter,
                    "the security key sent the CTAP error {code:#04x}"
                ),
            },
            Self::Framing(error) => error.fmt(formatter),
            Self::Cbor(error) => error.fmt(formatter),
            Self::Protocol(message) => write!(
                formatter,
                "the security key didn't follow the protocol: {message}"
            ),
            Self::NoCbor => formatter.write_str("the security key doesn't support CTAP2"),
        }
    }
}

impl std::error::Error for CtapError {}

const fn status_message(code: u8) -> Option<&'static str> {
    Some(match code {
        STATUS_UNSUPPORTED_EXTENSION => "the security key doesn't support a required extension",
        STATUS_CREDENTIAL_EXCLUDED => "the key already uses this security key",
        STATUS_UNSUPPORTED_ALGORITHM => "the security key doesn't support the algorithm",
        STATUS_OPERATION_DENIED => "the user denied the request on the security key",
        STATUS_UNSUPPORTED_OPTION => "the security key doesn't support a required option",
        STATUS_NO_CREDENTIALS => "the security key doesn't have the credential of the key",
        STATUS_PIN_INVALID => "the PIN isn't correct",
        STATUS_PIN_BLOCKED => "the PIN is blocked. Reset the security key",
        STATUS_PIN_AUTH_INVALID => "the PIN authentication isn't valid",
        STATUS_PIN_AUTH_BLOCKED => {
            "too many incorrect PINs. Remove the security key and insert it again"
        }
        STATUS_PIN_NOT_SET => "the security key has no PIN. Set a PIN on the security key first",
        STATUS_PIN_REQUIRED => "the security key requires a PIN",
        STATUS_PIN_POLICY_VIOLATION => "the PIN doesn't meet the policy of the security key",
        STATUS_UV_BLOCKED => "user verification is blocked. Use the PIN",
        STATUS_UV_INVALID => "user verification failed",
        STATUS_ACTION_TIMEOUT | STATUS_USER_ACTION_TIMEOUT => {
            "the security key wasn't touched in time"
        }
        _ => return None,
    })
}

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
    pub(crate) major: u8,
    pub(crate) minor: u8,
    pub(crate) build: u8,
    pub(crate) capabilities: u8,
}

#[derive(Debug)]
pub struct Device<T> {
    transport: T,
    channel: u32,
    version: DeviceVersion,
    cancelled: bool,
}

fn random_nonce() -> Result<[u8; NONCE_LENGTH], CtapError> {
    let mut nonce = [0; NONCE_LENGTH];
    getrandom::fill(&mut nonce)
        .map_err(|error| CtapError::Io(io::Error::other(error.to_string())))?;
    Ok(nonce)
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
        let nonce = random_nonce()?;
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
                return Err(CtapError::Protocol("the channel isn't valid"));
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
                cancelled: false,
            });
        }
    }

    pub const fn version(&self) -> DeviceVersion {
        self.version
    }

    #[cfg(test)]
    pub(crate) fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    fn cancel(&mut self) -> Result<(), CtapError> {
        send_message(&mut self.transport, self.channel, Command::Cancel, &[])
    }

    fn synchronize(&mut self, deadline: Instant) -> Result<(), CtapError> {
        let nonce = random_nonce()?;
        send_message(&mut self.transport, self.channel, Command::Init, &nonce)?;
        loop {
            let message = receive_message(&mut self.transport, self.channel, deadline)?
                .ok_or(CtapError::Timeout)?;
            if message.command == Command::Init
                && message.payload.get(..NONCE_LENGTH) == Some(&nonce)
            {
                self.cancelled = false;
                return Ok(());
            }
        }
    }

    fn finish_after_cancel(&mut self, result: CtapError) -> CtapError {
        self.cancelled = true;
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
        if self.cancelled {
            self.synchronize(deadline)?;
        }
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
