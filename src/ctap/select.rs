use std::fmt;
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use rustix::event::{PollFd, PollFlags, poll};
use rustix::fs::inotify::{self, CreateFlags, ReadFlags, WatchFlags};
use rustix::io::Errno;

use super::cbor::{self, Value};
use super::credential::{
    ALGORITHM_ES256, CLIENT_DATA_HASH_LENGTH, COMMAND_GET_ASSERTION, COMMAND_MAKE_CREDENTIAL,
    CREDENTIAL_TYPE, GET_ASSERTION_ALLOW_LIST, GET_ASSERTION_CLIENT_DATA_HASH,
    GET_ASSERTION_OPTIONS, GET_ASSERTION_RESPONSE_CREDENTIAL, GET_ASSERTION_RP_ID,
    MAKE_CREDENTIAL_AUTH_PARAM, MAKE_CREDENTIAL_CLIENT_DATA_HASH, MAKE_CREDENTIAL_PARAMETERS,
    MAKE_CREDENTIAL_PROTOCOL, MAKE_CREDENTIAL_RP, MAKE_CREDENTIAL_USER, OPTION_UP,
    credential_descriptor,
};
use super::device::{
    CtapError, Device, Keepalive, Observer, STATUS_NO_CREDENTIALS, STATUS_PIN_AUTH_INVALID,
    STATUS_PIN_INVALID, STATUS_PIN_NOT_SET, STATUS_UV_INVALID, Transport,
};
use super::info::{Info, OptionState};
use super::pin::PinProtocol;

pub(crate) const COMMAND_SELECTION: u8 = 0x0b;
pub(crate) const STATUS_LIMIT_EXCEEDED: u8 = 0x15;
pub(crate) const STATUS_REQUEST_TOO_LARGE: u8 = 0x39;
const DUMMY_RP_ID: &str = ".dummy";
const DUMMY_USER_ID: [u8; 1] = [0];
const DEFAULT_CREDENTIALS_IN_LIST: u64 = 1;
const STATUS_LENGTH: usize = 1;
const HOTPLUG_BUFFER_LENGTH: usize = 4096;
const HIDRAW_PREFIX: &[u8] = b"hidraw";

fn dummy_make_credential(protocol: Option<PinProtocol>) -> Value {
    let mut parameters = vec![
        (
            Value::Unsigned(MAKE_CREDENTIAL_CLIENT_DATA_HASH),
            Value::Bytes(vec![0; CLIENT_DATA_HASH_LENGTH]),
        ),
        (
            Value::Unsigned(MAKE_CREDENTIAL_RP),
            Value::Map(vec![(Value::text("id"), Value::text(DUMMY_RP_ID))]),
        ),
        (
            Value::Unsigned(MAKE_CREDENTIAL_USER),
            Value::Map(vec![
                (Value::text("id"), Value::Bytes(DUMMY_USER_ID.to_vec())),
                (Value::text("name"), Value::text("dummy")),
            ]),
        ),
        (
            Value::Unsigned(MAKE_CREDENTIAL_PARAMETERS),
            Value::Array(vec![Value::Map(vec![
                (Value::text("alg"), Value::integer(ALGORITHM_ES256)),
                (Value::text("type"), Value::text(CREDENTIAL_TYPE)),
            ])]),
        ),
    ];
    if let Some(protocol) = protocol {
        parameters.push((
            Value::Unsigned(MAKE_CREDENTIAL_AUTH_PARAM),
            Value::Bytes(Vec::new()),
        ));
        parameters.push((
            Value::Unsigned(MAKE_CREDENTIAL_PROTOCOL),
            Value::Unsigned(protocol.number()),
        ));
    }
    Value::Map(parameters)
}

pub fn wait_for_touch<T: Transport>(
    device: &mut Device<T>,
    info: &Info,
    deadline: Instant,
    observer: &mut dyn Observer,
) -> Result<(), CtapError> {
    if info.authenticator_selection {
        device.cbor(COMMAND_SELECTION, None, deadline, observer)?;
        return Ok(());
    }
    let protocol = (info.client_pin != OptionState::Unsupported)
        .then(|| PinProtocol::preferred(&info.pin_protocols).unwrap_or(PinProtocol::One));
    match device.cbor(
        COMMAND_MAKE_CREDENTIAL,
        Some(&dummy_make_credential(protocol)),
        deadline,
        observer,
    ) {
        Ok(_)
        | Err(CtapError::Status(
            STATUS_PIN_NOT_SET | STATUS_PIN_INVALID | STATUS_PIN_AUTH_INVALID | STATUS_UV_INVALID,
        )) => Ok(()),
        Err(error) => Err(error),
    }
}

struct RaceObserver<'a> {
    finished: &'a AtomicBool,
    cancelled: &'a AtomicBool,
}

impl Observer for RaceObserver<'_> {
    fn keepalive(&mut self, _status: Keepalive) {}

    fn cancelled(&mut self) -> bool {
        self.finished.load(Ordering::SeqCst) || self.cancelled.load(Ordering::SeqCst)
    }
}

fn race_error(errors: Vec<CtapError>) -> CtapError {
    let mut fallback = CtapError::Timeout;
    for error in errors {
        match error {
            CtapError::Cancelled | CtapError::Timeout => fallback = error,
            other => return other,
        }
    }
    fallback
}

pub fn touch_race<T: Transport + Send>(
    candidates: &mut [(Device<T>, Info)],
    deadline: Instant,
    cancelled: &AtomicBool,
) -> Result<usize, CtapError> {
    let finished = AtomicBool::new(false);
    let winner = Mutex::new(None);
    let errors = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for (index, (device, info)) in candidates.iter_mut().enumerate() {
            let (finished, winner, errors) = (&finished, &winner, &errors);
            scope.spawn(move || {
                let mut observer = RaceObserver {
                    finished,
                    cancelled,
                };
                match wait_for_touch(device, info, deadline, &mut observer) {
                    Ok(()) => {
                        let mut winner = winner.lock().expect("no thread panics with the lock");
                        if winner.is_none() {
                            *winner = Some(index);
                            finished.store(true, Ordering::SeqCst);
                        }
                    }
                    Err(error) => errors
                        .lock()
                        .expect("no thread panics with the lock")
                        .push(error),
                }
            });
        }
    });
    let winner = winner.into_inner().expect("no thread panicked");
    winner.ok_or_else(|| race_error(errors.into_inner().expect("no thread panicked")))
}

fn lookup_request(rp_id: &str, ids: &[&[u8]], client_data_hash: &[u8]) -> Value {
    Value::Map(vec![
        (Value::Unsigned(GET_ASSERTION_RP_ID), Value::text(rp_id)),
        (
            Value::Unsigned(GET_ASSERTION_CLIENT_DATA_HASH),
            Value::Bytes(client_data_hash.to_vec()),
        ),
        (
            Value::Unsigned(GET_ASSERTION_ALLOW_LIST),
            Value::Array(ids.iter().map(|id| credential_descriptor(id)).collect()),
        ),
        (
            Value::Unsigned(GET_ASSERTION_OPTIONS),
            Value::Map(vec![(Value::text(OPTION_UP), Value::Bool(false))]),
        ),
    ])
}

fn fits(info: &Info, rp_id: &str, ids: &[&[u8]]) -> bool {
    let request = lookup_request(rp_id, ids, &[0; CLIENT_DATA_HASH_LENGTH]);
    let length = STATUS_LENGTH + cbor::encode(&request).len();
    u64::try_from(length).is_ok_and(|length| length <= info.maximum_message_size)
}

fn batches<'a>(info: &Info, rp_id: &str, ids: &[&'a [u8]]) -> Vec<Vec<&'a [u8]>> {
    let count = usize::try_from(
        info.maximum_credential_count
            .unwrap_or(DEFAULT_CREDENTIALS_IN_LIST)
            .max(1),
    )
    .unwrap_or(usize::MAX);
    let mut batches: Vec<Vec<&[u8]>> = Vec::new();
    for id in ids {
        match batches.last_mut() {
            Some(batch) if batch.len() < count => {
                batch.push(id);
                if !fits(info, rp_id, batch) {
                    batch.pop();
                    batches.push(vec![id]);
                }
            }
            _ => batches.push(vec![id]),
        }
    }
    batches
}

fn lookup_batch<T: Transport>(
    device: &mut Device<T>,
    rp_id: &str,
    batch: &[&[u8]],
    deadline: Instant,
    observer: &mut dyn Observer,
) -> Result<Option<Vec<u8>>, CtapError> {
    let mut client_data_hash = [0; CLIENT_DATA_HASH_LENGTH];
    getrandom::fill(&mut client_data_hash).map_err(super::pin::randomness_error)?;
    let request = lookup_request(rp_id, batch, &client_data_hash);
    match device.cbor(COMMAND_GET_ASSERTION, Some(&request), deadline, observer) {
        Ok(response) => {
            let returned = response
                .as_ref()
                .and_then(|response| response.get_unsigned_key(GET_ASSERTION_RESPONSE_CREDENTIAL))
                .and_then(|credential| credential.get_text_key("id"))
                .and_then(Value::as_bytes);
            match (returned, batch) {
                (Some(id), _) if batch.contains(&id) => Ok(Some(id.to_vec())),
                (None, [only]) => Ok(Some(only.to_vec())),
                _ => Err(CtapError::Protocol(
                    "getAssertion returned a credential that wasn't requested",
                )),
            }
        }
        Err(CtapError::Status(STATUS_NO_CREDENTIALS)) => Ok(None),
        Err(error) => Err(error),
    }
}

pub fn find_credential<T: Transport>(
    device: &mut Device<T>,
    info: &Info,
    rp_id: &str,
    ids: &[&[u8]],
    deadline: Instant,
    observer: &mut dyn Observer,
) -> Result<Option<usize>, CtapError> {
    let usable: Vec<&[u8]> = ids
        .iter()
        .copied()
        .filter(|id| {
            info.maximum_credential_id_length
                .is_none_or(|maximum| u64::try_from(id.len()).is_ok_and(|length| length <= maximum))
        })
        .collect();
    for batch in batches(info, rp_id, &usable) {
        let found = match lookup_batch(device, rp_id, &batch, deadline, observer) {
            Err(CtapError::Status(STATUS_LIMIT_EXCEEDED | STATUS_REQUEST_TOO_LARGE))
                if batch.len() > 1 =>
            {
                let mut found = None;
                for id in &batch {
                    found = lookup_batch(device, rp_id, &[id], deadline, observer)?;
                    if found.is_some() {
                        break;
                    }
                }
                found
            }
            other => other?,
        };
        if let Some(found) = found {
            return Ok(ids.iter().position(|id| *id == found.as_slice()));
        }
    }
    Ok(None)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UvPlan {
    Presence,
    Pin(PinProtocol),
    BuiltIn,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanError {
    AlwaysUvEnabled,
    NoUserVerification,
    NoPinProtocol,
    PinNotPermitted,
}

impl fmt::Display for PlanError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::AlwaysUvEnabled => {
                "the security key now always verifies the user. Enroll it again for this key"
            }
            Self::NoUserVerification => {
                "the security key can't verify the user. Set a PIN on the security key"
            }
            Self::NoPinProtocol => "the security key has no PIN protocol that the agent supports",
            Self::PinNotPermitted => {
                "the security key doesn't allow the PIN for this operation. Use the built-in user verification of the security key"
            }
        })
    }
}

impl std::error::Error for PlanError {}

pub fn verification_plan(info: &Info, uv_required: bool) -> Result<UvPlan, PlanError> {
    if !uv_required {
        return if info.always_uv == OptionState::Enabled {
            Err(PlanError::AlwaysUvEnabled)
        } else {
            Ok(UvPlan::Presence)
        };
    }
    if info.user_verification == OptionState::Enabled {
        return Ok(UvPlan::BuiltIn);
    }
    if info.client_pin == OptionState::Enabled {
        if info.no_mc_ga_permissions_with_client_pin == OptionState::Enabled {
            return Err(PlanError::PinNotPermitted);
        }
        return PinProtocol::preferred(&info.pin_protocols)
            .map(UvPlan::Pin)
            .ok_or(PlanError::NoPinProtocol);
    }
    Err(PlanError::NoUserVerification)
}

pub(crate) fn enrollment_uv_required(info: &Info, requested: bool) -> bool {
    requested || info.always_uv == OptionState::Enabled
}

pub(crate) fn enrollment_plan(info: &Info, uv_required: bool) -> Result<UvPlan, PlanError> {
    let token_required = info.client_pin == OptionState::Enabled
        && info.make_credential_uv_not_required != OptionState::Enabled;
    verification_plan(
        info,
        enrollment_uv_required(info, uv_required) || token_required,
    )
}

#[derive(Debug)]
pub(crate) struct Hotplug {
    descriptor: OwnedFd,
}

impl Hotplug {
    pub fn new(devices: &Path) -> io::Result<Self> {
        let descriptor = inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK)?;
        inotify::add_watch(
            &descriptor,
            devices,
            WatchFlags::CREATE | WatchFlags::ATTRIB,
        )?;
        Ok(Self { descriptor })
    }

    fn drain(&self) -> io::Result<bool> {
        let mut buffer = vec![MaybeUninit::<u8>::uninit(); HOTPLUG_BUFFER_LENGTH];
        let mut reader = inotify::Reader::new(&self.descriptor, &mut buffer);
        let mut changed = false;
        loop {
            match reader.next() {
                Ok(event) => {
                    changed |= event.events().contains(ReadFlags::QUEUE_OVERFLOW)
                        || event
                            .file_name()
                            .is_some_and(|name| name.to_bytes().starts_with(HIDRAW_PREFIX));
                }
                Err(Errno::AGAIN) => return Ok(changed),
                Err(Errno::INTR) => {}
                Err(error) => return Err(error.into()),
            }
        }
    }

    pub fn wait(&self, deadline: Instant) -> io::Result<bool> {
        loop {
            if self.drain()? {
                return Ok(true);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(false);
            }
            let timeout = rustix::event::Timespec::try_from(remaining)
                .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
            let mut descriptors = [PollFd::new(&self.descriptor, PollFlags::IN)];
            match poll(&mut descriptors, Some(&timeout)) {
                Ok(_) | Err(Errno::INTR) => {}
                Err(error) => return Err(error.into()),
            }
        }
    }
}
