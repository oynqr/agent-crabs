use std::collections::VecDeque;
use std::io;
use std::time::{Duration, Instant};

use super::device::{CtapError, Device, Keepalive, NoObserver, Observer, Transport};
use super::hid::{self, BROADCAST_CHANNEL, Command, Packet};
use super::soft::{Behaviour, SOFT_AAGUID, SOFT_CHANNEL, SoftAuthenticator};
use super::{get_info, info};

const SHORT: Duration = Duration::from_millis(300);

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

fn open(behaviour: Behaviour) -> Device<SoftAuthenticator> {
    Device::open(SoftAuthenticator::new(behaviour), deadline()).unwrap()
}

#[derive(Default)]
struct Recorder {
    keepalives: Vec<Keepalive>,
    cancel_after: Option<usize>,
}

impl Observer for Recorder {
    fn keepalive(&mut self, status: Keepalive) {
        self.keepalives.push(status);
    }

    fn cancelled(&mut self) -> bool {
        self.cancel_after
            .is_some_and(|count| self.keepalives.len() >= count)
    }
}

#[test]
fn get_info_works_over_ctaphid() {
    let mut device = open(Behaviour::Answer);
    assert_eq!(device.version().protocol, 2);
    let info = get_info(&mut device, deadline()).unwrap();
    assert_eq!(info.aaguid, SOFT_AAGUID);
    assert!(info.supports_hmac_secret());
    assert_eq!(info.pin_protocols, [2]);
}

#[test]
fn keepalives_reach_the_observer() {
    let mut device = open(Behaviour::KeepaliveThenAnswer(3));
    let mut recorder = Recorder::default();
    let response = device
        .cbor(info::COMMAND_GET_INFO, None, deadline(), &mut recorder)
        .unwrap();
    assert!(response.is_some());
    assert_eq!(recorder.keepalives, [Keepalive::UserPresenceNeeded; 3]);
}

#[test]
fn a_cancelled_request_sends_cancel() {
    let mut device = open(Behaviour::WaitForTouch);
    let mut recorder = Recorder {
        cancel_after: Some(1),
        ..Recorder::default()
    };
    let started = Instant::now();
    let error = device
        .cbor(info::COMMAND_GET_INFO, None, deadline(), &mut recorder)
        .unwrap_err();
    assert!(matches!(error, CtapError::Cancelled), "{error:?}");
    assert_eq!(device.transport_mut().cancel_count, 1);
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[test]
fn a_late_cancel_reply_does_not_answer_the_next_request() {
    let mut device = open(Behaviour::WaitForTouch);
    device.transport_mut().late_cancel_reply = true;
    let mut recorder = Recorder {
        cancel_after: Some(1),
        ..Recorder::default()
    };
    let error = device
        .cbor(info::COMMAND_GET_INFO, None, deadline(), &mut recorder)
        .unwrap_err();
    assert!(matches!(error, CtapError::Cancelled), "{error:?}");
    device.transport_mut().behaviour = Behaviour::Answer;
    let info = get_info(&mut device, deadline()).unwrap();
    assert_eq!(info.aaguid, SOFT_AAGUID);
}

#[test]
fn a_request_without_touch_times_out_and_cancels() {
    let mut device = open(Behaviour::WaitForTouch);
    let started = Instant::now();
    let error = device
        .cbor(
            info::COMMAND_GET_INFO,
            None,
            Instant::now() + SHORT,
            &mut NoObserver,
        )
        .unwrap_err();
    assert!(matches!(error, CtapError::Timeout), "{error:?}");
    assert_eq!(device.transport_mut().cancel_count, 1);
    assert!(started.elapsed() < SHORT + Duration::from_secs(1));
}

#[test]
fn a_busy_device_is_reported() {
    let mut device = open(Behaviour::Busy);
    let error = get_info(&mut device, deadline()).unwrap_err();
    assert!(matches!(error, CtapError::Busy), "{error:?}");
}

#[test]
fn a_silent_device_times_out_during_init() {
    let started = Instant::now();
    let error = Device::open(
        SoftAuthenticator::new(Behaviour::Silent),
        Instant::now() + SHORT,
    )
    .unwrap_err();
    assert!(matches!(error, CtapError::Timeout), "{error:?}");
    assert!(started.elapsed() < SHORT + Duration::from_secs(1));
}

#[test]
fn unknown_commands_return_the_status() {
    let mut device = open(Behaviour::Answer);
    let error = device
        .cbor(0x40, None, deadline(), &mut NoObserver)
        .unwrap_err();
    assert!(matches!(error, CtapError::Status(0x01)), "{error:?}");
}

type Reply = Box<dyn FnOnce(&[Packet]) -> Packet>;

struct Scripted {
    sent: Vec<Packet>,
    replies: VecDeque<Reply>,
}

impl std::fmt::Debug for Scripted {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Scripted")
            .field("sent", &self.sent.len())
            .field("replies", &self.replies.len())
            .finish()
    }
}

impl Transport for Scripted {
    fn send(&mut self, packet: &Packet) -> io::Result<()> {
        self.sent.push(*packet);
        Ok(())
    }

    fn receive(&mut self, _deadline: Instant) -> io::Result<Option<Packet>> {
        Ok(self.replies.pop_front().map(|reply| reply(&self.sent)))
    }
}

fn init_reply(nonce_change: u8, channel: u32, capabilities: u8) -> Reply {
    Box::new(move |sent: &[Packet]| {
        let mut payload = sent[0][7..15].to_vec();
        payload[0] ^= nonce_change;
        payload.extend_from_slice(&channel.to_be_bytes());
        payload.extend_from_slice(&[2, 1, 0, 0, capabilities]);
        hid::fragment(BROADCAST_CHANNEL, Command::Init, &payload).unwrap()[0]
    })
}

fn scripted(replies: Vec<Reply>) -> Scripted {
    Scripted {
        sent: Vec::new(),
        replies: replies.into(),
    }
}

#[test]
fn init_ignores_replies_with_another_nonce() {
    let transport = scripted(vec![
        init_reply(1, 0x0505_0505, 0x04),
        init_reply(0, SOFT_CHANNEL, 0x04),
    ]);
    let device = Device::open(transport, deadline()).unwrap();
    assert_eq!(device.version().capabilities, 0x04);
}

#[test]
fn init_rejects_invalid_channels_and_devices_without_cbor() {
    for (channel, capabilities) in [(BROADCAST_CHANNEL, 0x04), (0, 0x04), (SOFT_CHANNEL, 0x01)] {
        let transport = scripted(vec![init_reply(0, channel, capabilities)]);
        assert!(Device::open(transport, deadline()).is_err());
    }
    let transport = scripted(vec![init_reply(1, SOFT_CHANNEL, 0x04)]);
    assert!(matches!(
        Device::open(transport, deadline()).unwrap_err(),
        CtapError::Timeout
    ));
}

#[test]
fn responses_with_invalid_cbor_are_rejected() {
    let reply: Reply = Box::new(|_: &[Packet]| {
        hid::fragment(SOFT_CHANNEL, Command::Cbor, &[0x00, 0xa1, 0x01]).unwrap()[0]
    });
    let mut device = Device::open(
        scripted(vec![init_reply(0, SOFT_CHANNEL, 0x04), reply]),
        deadline(),
    )
    .unwrap();
    assert!(matches!(
        get_info(&mut device, deadline()).unwrap_err(),
        CtapError::Cbor(_)
    ));
}
