use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::enroll::{self, CreateRequest};
use super::fido::{AnyTransport, Candidate, DeviceSource, FidoManager, open_candidate};
use super::keys::{KeyConstraints, KeySource, LoadedKey, SkKey, StoredKey};
use super::peer::Peer;
use super::salt::SaltCell;
use super::server::Forget;
use super::server::{SignRequest, Signer};
use super::session::Session;
use super::signer::{FidoSigner, SignError, SignerConfig};
use super::ticket::TicketRequest;
use super::ticket::{Refusal, Terminal, TerminalSource, TicketPolicy, TicketPurpose, Tickets};
use crate::agent::SignPurpose;
use crate::composite::mldsa44_ed25519::Mldsa44Ed25519Seed;
use crate::composite::mldsa87_p384::{self, Mldsa87P384Secret};
use crate::ctap::cbor::Value;
use crate::ctap::credential::{self, GetAssertion, MakeCredential, Verification};
use crate::ctap::emulator::Config;
use crate::ctap::hid::Packet;
use crate::ctap::pin::{self, PinProtocol};
use crate::ctap::select::Hotplug;
use crate::ctap::soft::{Behaviour, SoftAuthenticator};
use crate::ctap::{Device, NoObserver, Transport};
use crate::key::PublicKey;
use crate::keyfile::AnyKeyFile;
use crate::keyfile::{
    Credential, HmacSecretOutput, KeyFile, NewKeyFile, RP_ID, SECRET_LENGTH, SaltSecret, WrapFlags,
};
use crate::keyring::TicketStore;
use crate::prompt::protocol::Description;
use crate::prompt::scripted::{Received, Responder, ScriptedBroker};
use crate::prompt::{Answer, BrokerMessage, BrokerRegistry, DaemonMessage, PromptKind};
use crate::sshsig::{HashAlgorithm, SignedData, signed_data_for_message};

pub(super) const SALT: [u8; SECRET_LENGTH] = [0x55; SECRET_LENGTH];
const PIN: &[u8] = b"4711";
const WRONG_PIN: &[u8] = b"0000";
pub(super) const MESSAGE: &[u8] = b"data to sign";
const TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub(super) struct SharedSoft(Arc<Mutex<SoftAuthenticator>>);

impl Transport for SharedSoft {
    fn send(&mut self, packet: &Packet) -> std::io::Result<()> {
        self.0.lock().unwrap().send(packet)
    }

    fn receive(&mut self, deadline: Instant) -> std::io::Result<Option<Packet>> {
        self.0.lock().unwrap().receive(deadline)
    }
}

pub(super) struct SoftSource(pub(super) Vec<SharedSoft>);

impl DeviceSource for SoftSource {
    fn open(&self, deadline: Instant) -> Vec<Candidate> {
        self.0
            .iter()
            .enumerate()
            .filter_map(|(index, soft)| {
                let transport: AnyTransport = Box::new(soft.clone());
                open_candidate(format!("soft {index}"), transport, deadline).ok()
            })
            .collect()
    }
}

fn deadline() -> Instant {
    Instant::now() + TIMEOUT
}

pub(super) fn soft(config: Config) -> SharedSoft {
    SharedSoft(Arc::new(Mutex::new(SoftAuthenticator::with_config(
        Behaviour::Answer,
        config,
    ))))
}

fn device(soft: &SharedSoft) -> Device<SharedSoft> {
    Device::open(soft.clone(), deadline()).unwrap()
}

fn key_file(soft: &SharedSoft, salt_secret: &SaltSecret, uv_required: bool) -> KeyFile {
    let mut device = device(soft);
    let protocol = PinProtocol::Two;
    let token = uv_required.then(|| {
        let agreement = pin::key_agreement(&mut device, protocol, deadline()).unwrap();
        pin::pin_token_with(&mut device, &agreement, PIN, None, deadline()).unwrap()
    });
    let verification = token
        .as_ref()
        .map_or(Verification::Presence, Verification::Token);
    let created = credential::make_credential(
        &mut device,
        &MakeCredential {
            rp_id: RP_ID,
            user_name: "test",
            exclude: &[],
            cred_protect: None,
            verification,
            hmac_secret_mc: None,
        },
        deadline(),
        &mut NoObserver,
    )
    .unwrap();
    let new = NewKeyFile::new(salt_secret).unwrap();
    let pending = new.prepare_wrap(salt_secret).unwrap();
    let agreement = pin::key_agreement(&mut device, protocol, deadline()).unwrap();
    let assertion = credential::get_assertion(
        &mut device,
        &GetAssertion {
            rp_id: RP_ID,
            credential_id: &created.credential_id,
            client_data_hash: None,
            user_presence: true,
            verification,
            hmac_secret: Some((&agreement, pending.salt.as_bytes())),
        },
        deadline(),
        &mut NoObserver,
    )
    .unwrap();
    let output = HmacSecretOutput::from_bytes(&assertion.hmac_secret_output.unwrap());
    let credential = Credential {
        rp_id: RP_ID.into(),
        credential_id: created.credential_id.into(),
        flags: WrapFlags::new(uv_required, false),
        aaguid: created.aaguid,
        label: "Soft Key".into(),
    };
    new.finish(
        &Mldsa44Ed25519Seed::from_bytes(&[0x66; 64]),
        "signer@test",
        vec![(credential, pending, output)],
    )
    .unwrap()
}

pub(super) fn loaded(file: KeyFile) -> Arc<LoadedKey> {
    Arc::new(LoadedKey {
        public_key: PublicKey::MlDsa44Ed25519(file.public_key().clone()),
        comment: file.comment().to_owned(),
        stored: StoredKey::MlDsa44Ed25519(Box::new(file)),
        source: KeySource::State,
        path: PathBuf::new(),
        constraints: KeyConstraints::default(),
    })
}

pub(super) struct Setup {
    pub(super) signer: FidoSigner,
    pub(super) registry: Arc<BrokerRegistry>,
}

pub(super) fn setup(devices: Vec<SharedSoft>) -> Setup {
    setup_waiting(devices, Duration::ZERO)
}

fn setup_waiting(devices: Vec<SharedSoft>, device_wait: Duration) -> Setup {
    let registry = BrokerRegistry::new();
    let signer = FidoSigner::new(
        FidoManager::start().unwrap(),
        Arc::new(SoftSource(devices)),
        Arc::clone(&registry),
        Arc::new(SaltSecret::from_bytes(&SALT)),
        SignerConfig {
            touch_timeout: TIMEOUT,
            pin_timeout: TIMEOUT,
            device_wait,
            probe_timeout: TIMEOUT,
        },
    );
    Setup { signer, registry }
}

pub(super) fn connect(registry: &Arc<BrokerRegistry>, responder: Responder) -> ScriptedBroker {
    let (daemon, broker) = UnixStream::pair().unwrap();
    let scripted = ScriptedBroker::start(broker, responder).unwrap();
    registry.register(daemon, deadline()).unwrap();
    scripted
}

pub(super) fn sign(signer: &FidoSigner, key: &Arc<LoadedKey>) -> Option<Vec<u8>> {
    let purpose = SignPurpose::Unknown;
    signer.sign(&SignRequest {
        key,
        client: None,
        data: MESSAGE,
        flags: 0,
        purpose: &purpose,
        peer: Peer {
            pid: std::process::id(),
            uid: 0,
            gid: 0,
        },
        forwarded_via: Vec::new(),
        session: &Session::default(),
    })
}

pub(super) fn prompt_kinds(broker: &ScriptedBroker) -> Vec<String> {
    broker
        .received()
        .iter()
        .filter_map(|message| match message {
            DaemonMessage::Prompt(prompt) => Some(format!("{:?}", prompt.kind)),
            DaemonMessage::Close { .. } => Some("Close".into()),
            _ => None,
        })
        .collect()
}

pub(super) fn silent() -> Responder {
    Box::new(|_: &Received| Vec::new())
}

#[test]
fn a_touch_decrypts_the_key_and_signs() {
    let device = soft(Config::default());
    let salt_secret = SaltSecret::from_bytes(&SALT);
    let key = loaded(key_file(&device, &salt_secret, false));
    let setup = setup(vec![device]);
    let broker = connect(&setup.registry, silent());
    let blob = sign(&setup.signer, &key).unwrap();
    key.public_key.verify(MESSAGE, &blob).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(prompt_kinds(&broker), ["Touch", "Close"]);
}

#[test]
fn the_pin_is_asked_again_after_a_wrong_pin() {
    let config = Config {
        pin_protocols: vec![2],
        ..Config::default()
    };
    let device = soft(config);
    {
        let mut opened = super::signer_tests::device(&device);
        pin::set_pin(&mut opened, PinProtocol::Two, PIN, deadline()).unwrap();
    }
    let salt_secret = SaltSecret::from_bytes(&SALT);
    let key = loaded(key_file(&device, &salt_secret, true));
    let setup = setup(vec![device]);
    let attempts = Arc::new(Mutex::new(0));
    let counter = Arc::clone(&attempts);
    let responder: Responder = Box::new(move |received: &Received| match &received.message {
        DaemonMessage::Prompt(prompt) if matches!(prompt.kind, PromptKind::Pin { .. }) => {
            let mut count = counter.lock().unwrap();
            *count += 1;
            let pin = if *count == 1 { WRONG_PIN } else { PIN };
            vec![BrokerMessage::Answer {
                id: prompt.id,
                answer: Answer::Pin(pin.to_vec().into()),
            }]
        }
        _ => Vec::new(),
    });
    let broker = connect(&setup.registry, responder);
    let blob = sign(&setup.signer, &key).unwrap();
    key.public_key.verify(MESSAGE, &blob).unwrap();
    assert_eq!(*attempts.lock().unwrap(), 2);
    let kinds = prompt_kinds(&broker);
    assert!(kinds[0].starts_with("Pin"), "{kinds:?}");
    assert!(kinds[1].starts_with("Pin"), "{kinds:?}");
    assert_ne!(kinds[0], kinds[1]);
}

#[test]
fn a_declined_pin_refuses_the_signature() {
    let device = soft(Config::default());
    {
        let mut opened = super::signer_tests::device(&device);
        pin::set_pin(&mut opened, PinProtocol::Two, PIN, deadline()).unwrap();
    }
    let salt_secret = SaltSecret::from_bytes(&SALT);
    let key = loaded(key_file(&device, &salt_secret, true));
    let setup = setup(vec![device]);
    let responder: Responder = Box::new(|received: &Received| match &received.message {
        DaemonMessage::Prompt(prompt) => vec![BrokerMessage::Answer {
            id: prompt.id,
            answer: Answer::Cancelled,
        }],
        _ => Vec::new(),
    });
    let _broker = connect(&setup.registry, responder);
    assert!(sign(&setup.signer, &key).is_none());
}

#[test]
fn without_a_broker_nothing_is_signed() {
    let device = soft(Config::default());
    let salt_secret = SaltSecret::from_bytes(&SALT);
    let key = loaded(key_file(&device, &salt_secret, false));
    let setup = setup(vec![device]);
    let start = Instant::now();
    assert!(sign(&setup.signer, &key).is_none());
    assert!(start.elapsed() < Duration::from_secs(1));
}

#[test]
fn a_missing_security_key_fails_fast_with_a_notice() {
    let enrolled = soft(Config::default());
    let salt_secret = SaltSecret::from_bytes(&SALT);
    let key = loaded(key_file(&enrolled, &salt_secret, false));
    let setup = setup(vec![soft(Config::default())]);
    let broker = connect(&setup.registry, silent());
    let start = Instant::now();
    assert!(sign(&setup.signer, &key).is_none());
    assert!(start.elapsed() < Duration::from_secs(2));
    let received = wait_for_messages(&broker, 1);
    assert_eq!(received.len(), 1, "{received:?}");
    let DaemonMessage::DeviceMissing(notice) = &received[0] else {
        panic!("{received:?}");
    };
    assert!(
        format!("{:?}", notice.kind).contains("Soft Key"),
        "{received:?}"
    );
}

#[test]
fn the_security_key_count_in_the_too_few_message_agrees_with_the_number() {
    let message = |found, needed| SignError::TooFewDevices { found, needed }.to_string();
    assert_eq!(
        message(0, 1),
        "The request needs at least 1 usable security key, but 0 usable security keys are connected."
    );
    assert_eq!(
        message(1, 2),
        "The request needs at least 2 usable security keys, but 1 usable security key is connected."
    );
}

#[test]
fn a_second_security_key_is_found() {
    let enrolled = soft(Config::default());
    let salt_secret = SaltSecret::from_bytes(&SALT);
    let key = loaded(key_file(&enrolled, &salt_secret, false));
    let setup = setup(vec![soft(Config::default()), enrolled]);
    let _broker = connect(&setup.registry, silent());
    let blob = sign(&setup.signer, &key).unwrap();
    key.public_key.verify(MESSAGE, &blob).unwrap();
}

const SK_APPLICATION: &str = "ssh:";
const CBOR_INIT_COMMAND: u8 = 0x90;
const GET_ASSERTION_COMMAND: u8 = 0x02;
const INIT_COMMAND_OFFSET: usize = 4;
const INIT_PAYLOAD_OFFSET: usize = 7;
const CRED_PROTECT_UV_REQUIRED: u64 = 3;
const SK_FLAGS_TOUCH: u8 = 0x01;
const SK_FLAGS_TOUCH_AND_PIN: u8 = 0x05;
const FAST_FAILURE: Duration = Duration::from_secs(3);

struct TouchGate(SharedSoft);

impl Transport for TouchGate {
    fn send(&mut self, packet: &Packet) -> std::io::Result<()> {
        if packet[INIT_COMMAND_OFFSET] == CBOR_INIT_COMMAND
            && packet[INIT_PAYLOAD_OFFSET] == GET_ASSERTION_COMMAND
        {
            self.0.0.lock().unwrap().behaviour = Behaviour::WaitForTouch;
        }
        self.0.send(packet)
    }

    fn receive(&mut self, deadline: Instant) -> std::io::Result<Option<Packet>> {
        self.0.receive(deadline)
    }
}

struct GatedSource(SharedSoft);

impl DeviceSource for GatedSource {
    fn open(&self, deadline: Instant) -> Vec<Candidate> {
        let transport: AnyTransport = Box::new(TouchGate(self.0.clone()));
        open_candidate("gated".into(), transport, deadline)
            .into_iter()
            .collect()
    }
}

pub(super) fn with_pin(config: Config) -> SharedSoft {
    let device = soft(config);
    {
        let mut opened = super::signer_tests::device(&device);
        pin::set_pin(&mut opened, PinProtocol::Two, PIN, deadline()).unwrap();
    }
    device
}

fn sk_key(soft: &SharedSoft, flags: u8, cred_protect: Option<u64>) -> Arc<LoadedKey> {
    let mut device = device(soft);
    let created = credential::make_credential(
        &mut device,
        &MakeCredential {
            rp_id: SK_APPLICATION,
            user_name: "sk",
            exclude: &[],
            cred_protect,
            verification: Verification::Presence,
            hmac_secret_mc: None,
        },
        deadline(),
        &mut NoObserver,
    )
    .unwrap();
    let Some(Value::Bytes(x)) = created.public_key.get(&Value::Negative(1)) else {
        panic!("the credential has no Ed25519 key");
    };
    Arc::new(LoadedKey {
        stored: StoredKey::Sk(SkKey {
            application: SK_APPLICATION.into(),
            flags,
            key_handle: created.credential_id.into(),
        }),
        public_key: PublicKey::SkEd25519 {
            key: x.as_slice().try_into().unwrap(),
            application: SK_APPLICATION.into(),
        },
        comment: "sk@test".into(),
        source: KeySource::State,
        path: PathBuf::new(),
        constraints: KeyConstraints::default(),
    })
}

pub(super) fn pin_responder() -> Responder {
    Box::new(|received: &Received| match &received.message {
        DaemonMessage::Prompt(prompt) if matches!(prompt.kind, PromptKind::Pin { .. }) => {
            vec![BrokerMessage::Answer {
                id: prompt.id,
                answer: Answer::Pin(PIN.to_vec().into()),
            }]
        }
        _ => Vec::new(),
    })
}

fn setup_with(source: Arc<dyn DeviceSource>) -> Setup {
    let registry = BrokerRegistry::new();
    let signer = FidoSigner::new(
        FidoManager::start().unwrap(),
        source,
        Arc::clone(&registry),
        Arc::new(SaltSecret::from_bytes(&SALT)),
        SignerConfig {
            touch_timeout: TIMEOUT,
            pin_timeout: TIMEOUT,
            device_wait: Duration::ZERO,
            probe_timeout: TIMEOUT,
        },
    );
    Setup { signer, registry }
}

fn sign_for(
    signer: &FidoSigner,
    key: &Arc<LoadedKey>,
    client: Option<&UnixStream>,
) -> Option<Vec<u8>> {
    let purpose = SignPurpose::Unknown;
    signer.sign(&SignRequest {
        key,
        client: client.map(AsFd::as_fd),
        data: MESSAGE,
        flags: 0,
        purpose: &purpose,
        peer: Peer {
            pid: std::process::id(),
            uid: 0,
            gid: 0,
        },
        forwarded_via: Vec::new(),
        session: &Session::default(),
    })
}

#[test]
fn sk_keys_sign_with_a_touch() {
    let device = soft(Config::default());
    let key = sk_key(&device, SK_FLAGS_TOUCH, None);
    let setup = setup(vec![device]);
    let broker = connect(&setup.registry, silent());
    let blob = sign(&setup.signer, &key).unwrap();
    key.public_key.verify(MESSAGE, &blob).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(prompt_kinds(&broker), ["Touch", "Close"]);
}

#[test]
fn verify_required_sk_keys_sign_with_the_pin() {
    let device = with_pin(Config::default());
    let key = sk_key(
        &device,
        SK_FLAGS_TOUCH_AND_PIN,
        Some(CRED_PROTECT_UV_REQUIRED),
    );
    let setup = setup(vec![device]);
    let broker = connect(&setup.registry, pin_responder());
    let blob = sign(&setup.signer, &key).unwrap();
    key.public_key.verify(MESSAGE, &blob).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut kinds = prompt_kinds(&broker);
    while !kinds.iter().any(|kind| kind == "Touch") && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
        kinds = prompt_kinds(&broker);
    }
    assert!(kinds[0].starts_with("Pin"), "{kinds:?}");
    assert!(kinds.iter().any(|kind| kind == "Touch"), "{kinds:?}");
}

const SK_FLAGS_PIN_ONLY: u8 = 0x04;

#[test]
fn verify_required_sk_keys_without_touch_show_no_touch_prompt() {
    let device = with_pin(Config::default());
    let key = sk_key(&device, SK_FLAGS_PIN_ONLY, Some(CRED_PROTECT_UV_REQUIRED));
    let setup = setup(vec![device]);
    let broker = connect(&setup.registry, pin_responder());
    let blob = sign(&setup.signer, &key).unwrap();
    key.public_key.verify(MESSAGE, &blob).unwrap();
    let kinds = prompt_kinds(&broker);
    assert!(kinds[0].starts_with("Pin"), "{kinds:?}");
    assert!(!kinds.iter().any(|kind| kind == "Touch"), "{kinds:?}");
}

#[test]
fn a_cancelled_prompt_stops_the_touch() {
    let device = with_pin(Config::default());
    let key = sk_key(
        &device,
        SK_FLAGS_TOUCH_AND_PIN,
        Some(CRED_PROTECT_UV_REQUIRED),
    );
    let setup = setup_with(Arc::new(GatedSource(device.clone())));
    let responder: Responder = Box::new(|received: &Received| match &received.message {
        DaemonMessage::Prompt(prompt) => match prompt.kind {
            PromptKind::Pin { .. } => vec![BrokerMessage::Answer {
                id: prompt.id,
                answer: Answer::Pin(PIN.to_vec().into()),
            }],
            PromptKind::Touch => vec![BrokerMessage::Answer {
                id: prompt.id,
                answer: Answer::Cancelled,
            }],
            _ => Vec::new(),
        },
        _ => Vec::new(),
    });
    let broker = connect(&setup.registry, responder);
    let start = Instant::now();
    assert!(sign(&setup.signer, &key).is_none());
    assert!(start.elapsed() < FAST_FAILURE);
    assert!(prompt_kinds(&broker).iter().any(|kind| kind == "Touch"));
    assert!(device.0.lock().unwrap().cancel_count > 0);
}

#[test]
fn a_client_that_hangs_up_stops_the_touch() {
    let device = with_pin(Config::default());
    let key = sk_key(
        &device,
        SK_FLAGS_TOUCH_AND_PIN,
        Some(CRED_PROTECT_UV_REQUIRED),
    );
    let setup = setup_with(Arc::new(GatedSource(device.clone())));
    let (client, peer) = UnixStream::pair().unwrap();
    let peer = Mutex::new(Some(peer));
    let responder: Responder = Box::new(move |received: &Received| match &received.message {
        DaemonMessage::Prompt(prompt) => match prompt.kind {
            PromptKind::Pin { .. } => vec![BrokerMessage::Answer {
                id: prompt.id,
                answer: Answer::Pin(PIN.to_vec().into()),
            }],
            PromptKind::Touch => {
                drop(peer.lock().unwrap().take());
                Vec::new()
            }
            _ => Vec::new(),
        },
        _ => Vec::new(),
    });
    let broker = connect(&setup.registry, responder);
    let start = Instant::now();
    assert!(sign_for(&setup.signer, &key, Some(&client)).is_none());
    assert!(start.elapsed() < FAST_FAILURE);
    assert!(prompt_kinds(&broker).iter().any(|kind| kind == "Touch"));
    assert!(device.0.lock().unwrap().cancel_count > 0);
}

const GET_INFO_COMMAND: u8 = 0x04;
const CLIENT_PIN_COMMAND: u8 = 0x06;

struct SelectionGate(SharedSoft);

impl Transport for SelectionGate {
    fn send(&mut self, packet: &Packet) -> std::io::Result<()> {
        if packet[INIT_COMMAND_OFFSET] == CBOR_INIT_COMMAND
            && ![GET_INFO_COMMAND, CLIENT_PIN_COMMAND].contains(&packet[INIT_PAYLOAD_OFFSET])
        {
            self.0.0.lock().unwrap().behaviour = Behaviour::WaitForTouch;
        }
        self.0.send(packet)
    }

    fn receive(&mut self, deadline: Instant) -> std::io::Result<Option<Packet>> {
        self.0.receive(deadline)
    }
}

struct SelectionSource(Vec<SharedSoft>);

impl DeviceSource for SelectionSource {
    fn open(&self, deadline: Instant) -> Vec<Candidate> {
        self.0
            .iter()
            .enumerate()
            .filter_map(|(index, device)| {
                let transport: AnyTransport = Box::new(SelectionGate(device.clone()));
                open_candidate(format!("gated {index}"), transport, deadline).ok()
            })
            .collect()
    }
}

#[test]
fn a_cancelled_prompt_stops_the_touch_to_select() {
    let first = with_pin(Config::default());
    let second = with_pin(Config::default());
    let key = sk_key(
        &first,
        SK_FLAGS_TOUCH_AND_PIN,
        Some(CRED_PROTECT_UV_REQUIRED),
    );
    let setup = setup_with(Arc::new(SelectionSource(vec![
        first.clone(),
        second.clone(),
    ])));
    let broker = connect(
        &setup.registry,
        Box::new(|received: &Received| match &received.message {
            DaemonMessage::Prompt(prompt) if prompt.kind == PromptKind::Touch => {
                vec![BrokerMessage::Answer {
                    id: prompt.id,
                    answer: Answer::Cancelled,
                }]
            }
            _ => Vec::new(),
        }),
    );
    let start = Instant::now();
    assert!(sign(&setup.signer, &key).is_none());
    assert!(start.elapsed() < FAST_FAILURE);
    assert_eq!(prompt_kinds(&broker)[0], "Touch");
    assert!(first.0.lock().unwrap().cancel_count > 0);
    assert!(second.0.lock().unwrap().cancel_count > 0);
}

#[test]
fn a_client_that_hangs_up_stops_the_pin_request() {
    let device = with_pin(Config::default());
    let key = sk_key(
        &device,
        SK_FLAGS_TOUCH_AND_PIN,
        Some(CRED_PROTECT_UV_REQUIRED),
    );
    let setup = setup(vec![device]);
    let (client, peer) = UnixStream::pair().unwrap();
    let peer = Mutex::new(Some(peer));
    let broker = connect(
        &setup.registry,
        Box::new(move |received: &Received| {
            if let DaemonMessage::Prompt(prompt) = &received.message
                && matches!(prompt.kind, PromptKind::Pin { .. })
            {
                drop(peer.lock().unwrap().take());
            }
            Vec::new()
        }),
    );
    let start = Instant::now();
    assert!(sign_for(&setup.signer, &key, Some(&client)).is_none());
    assert!(start.elapsed() < FAST_FAILURE);
    let kinds = prompt_kinds(&broker);
    assert!(kinds[0].starts_with("Pin"), "{kinds:?}");
}

fn with_confirm(key: Arc<LoadedKey>) -> Arc<LoadedKey> {
    let mut key = Arc::try_unwrap(key).unwrap();
    key.constraints.confirm = true;
    Arc::new(key)
}

fn confirm_responder(answer: Answer) -> Responder {
    Box::new(move |received: &Received| match &received.message {
        DaemonMessage::Prompt(prompt) if prompt.kind == PromptKind::Confirm => {
            vec![BrokerMessage::Answer {
                id: prompt.id,
                answer: answer.clone(),
            }]
        }
        _ => Vec::new(),
    })
}

#[test]
fn confirm_keys_ask_before_the_touch() {
    let device = soft(Config::default());
    let key = with_confirm(sk_key(&device, SK_FLAGS_TOUCH, None));
    let setup = setup(vec![device]);
    let broker = connect(&setup.registry, confirm_responder(Answer::Approved));
    let blob = sign(&setup.signer, &key).unwrap();
    key.public_key.verify(MESSAGE, &blob).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    let kinds = prompt_kinds(&broker);
    assert_eq!(kinds[0], "Confirm", "{kinds:?}");
    assert!(kinds.iter().any(|kind| kind == "Touch"), "{kinds:?}");
}

#[test]
fn a_denied_confirmation_refuses_the_signature() {
    let device = soft(Config::default());
    let key = with_confirm(sk_key(&device, SK_FLAGS_TOUCH, None));
    let setup = setup(vec![device]);
    let broker = connect(&setup.registry, confirm_responder(Answer::Denied));
    assert!(sign(&setup.signer, &key).is_none());
    std::thread::sleep(Duration::from_millis(100));
    let kinds = prompt_kinds(&broker);
    assert!(!kinds.iter().any(|kind| kind == "Touch"), "{kinds:?}");
}

const DEVICE_WAIT: Duration = Duration::from_secs(5);
const REPROBE_INTERVAL: Duration = Duration::from_secs(2);

struct LateSource {
    device: SharedSoft,
    probes: AtomicUsize,
    watched: Option<PathBuf>,
}

impl DeviceSource for LateSource {
    fn open(&self, deadline: Instant) -> Vec<Candidate> {
        if self.probes.fetch_add(1, Ordering::SeqCst) == 0 {
            return Vec::new();
        }
        SoftSource(vec![self.device.clone()]).open(deadline)
    }

    fn hotplug(&self) -> Option<Hotplug> {
        self.watched
            .as_deref()
            .map(|directory| Hotplug::new(directory).unwrap())
    }
}

fn sign_with_late_device(watched: Option<PathBuf>) {
    let device = soft(Config::default());
    let salt_secret = SaltSecret::from_bytes(&SALT);
    let key = loaded(key_file(&device, &salt_secret, false));
    let registry = BrokerRegistry::new();
    let signer = FidoSigner::new(
        FidoManager::start().unwrap(),
        Arc::new(LateSource {
            device,
            probes: AtomicUsize::new(0),
            watched,
        }),
        Arc::clone(&registry),
        Arc::new(salt_secret),
        SignerConfig {
            touch_timeout: TIMEOUT,
            pin_timeout: TIMEOUT,
            device_wait: DEVICE_WAIT,
            probe_timeout: TIMEOUT,
        },
    );
    let broker = connect(&registry, silent());
    let start = Instant::now();
    let blob = sign(&signer, &key).unwrap();
    key.public_key.verify(MESSAGE, &blob).unwrap();
    let elapsed = start.elapsed();
    assert!(elapsed >= REPROBE_INTERVAL, "{elapsed:?}");
    assert!(elapsed < DEVICE_WAIT, "{elapsed:?}");
    assert!(prompt_kinds(&broker)[0].starts_with("NoDevice"));
}

#[test]
fn a_security_key_found_later_is_used_without_a_hotplug_monitor() {
    sign_with_late_device(None);
}

#[test]
fn a_security_key_found_later_is_used_without_a_hotplug_event() {
    let directory =
        std::env::temp_dir().join(format!("agent-crabs-signer-hotplug-{}", std::process::id()));
    std::fs::create_dir(&directory).unwrap();
    sign_with_late_device(Some(directory.clone()));
    std::fs::remove_dir(&directory).unwrap();
}

#[test]
fn prompts_carry_the_requester_and_the_forwarding_chain() {
    let device = soft(Config::default());
    let key = sk_key(&device, SK_FLAGS_TOUCH, None);
    let setup = setup(vec![device]);
    let broker = connect(&setup.registry, silent());
    let (client, _ours) = UnixStream::pair().unwrap();
    let purpose = SignPurpose::Unknown;
    let chain = vec!["SHA256:first".to_owned(), "SHA256:second".to_owned()];
    let blob = setup
        .signer
        .sign(&SignRequest {
            key: &key,
            client: Some(client.as_fd()),
            data: MESSAGE,
            flags: 0,
            purpose: &purpose,
            peer: Peer {
                pid: std::process::id(),
                uid: 0,
                gid: 0,
            },
            forwarded_via: chain.clone(),
            session: &Session::default(),
        })
        .unwrap();
    key.public_key.verify(MESSAGE, &blob).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    let prompts: Vec<_> = broker
        .received()
        .into_iter()
        .filter_map(|message| match message {
            DaemonMessage::Prompt(prompt) => Some(prompt),
            _ => None,
        })
        .collect();
    assert_eq!(prompts.len(), 1);
    assert_eq!(prompts[0].forwarded_via, chain);
    assert_eq!(prompts[0].requester.pid, std::process::id());
    let own_comm = std::fs::read_to_string("/proc/self/comm").unwrap();
    assert_eq!(prompts[0].requester.comm, own_comm.trim_end());
    assert_ne!(prompts[0].requester.argv, Vec::<String>::new());
}

fn descriptor_pid(descriptor: &std::os::fd::OwnedFd) -> Option<u32> {
    use std::os::fd::AsRawFd as _;
    let info =
        std::fs::read_to_string(format!("/proc/self/fdinfo/{}", descriptor.as_raw_fd())).ok()?;
    info.lines()
        .find_map(|line| line.strip_prefix("Pid:"))
        .and_then(|pid| pid.trim().parse().ok())
}

#[test]
fn every_prompt_carries_the_pidfd_of_the_requester() {
    let device = soft(Config::default());
    let key = sk_key(&device, SK_FLAGS_TOUCH, None);
    let setup = setup(vec![device]);
    let (client, _peer) = UnixStream::pair().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let record = Arc::clone(&seen);
    let responder: Responder = Box::new(move |received: &Received| {
        if matches!(received.message, DaemonMessage::Prompt(_)) {
            record.lock().unwrap().push(
                received
                    .descriptors
                    .iter()
                    .map(descriptor_pid)
                    .collect::<Vec<_>>(),
            );
        }
        Vec::new()
    });
    let broker = connect(&setup.registry, responder);
    let blob = sign_for(&setup.signer, &key, Some(&client)).unwrap();
    key.public_key.verify(MESSAGE, &blob).unwrap();
    let deadline = Instant::now() + TIMEOUT;
    while seen.lock().unwrap().is_empty() {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(10));
    }
    let seen = seen.lock().unwrap().clone();
    assert_ne!(prompt_kinds(&broker), Vec::<String>::new());
    for descriptors in seen {
        assert_eq!(descriptors, vec![Some(std::process::id())]);
    }
}

const SHORT_DEVICE_WAIT: Duration = Duration::from_millis(600);
const PROMPT_ANSWER_LIMIT: Duration = Duration::from_secs(2);

fn missing_key() -> Arc<LoadedKey> {
    let enrolled = soft(Config::default());
    let salt_secret = SaltSecret::from_bytes(&SALT);
    loaded(key_file(&enrolled, &salt_secret, false))
}

const MESSAGE_POLL_INTERVAL: Duration = Duration::from_millis(10);
const LATE_MESSAGE_WAIT: Duration = Duration::from_millis(100);

fn wait_for_messages(broker: &ScriptedBroker, count: usize) -> Vec<DaemonMessage> {
    let deadline = Instant::now() + TIMEOUT;
    while broker.received().len() < count {
        assert!(Instant::now() < deadline);
        std::thread::sleep(MESSAGE_POLL_INTERVAL);
    }
    std::thread::sleep(LATE_MESSAGE_WAIT);
    broker.received()
}

#[test]
fn the_missing_security_key_window_closes_when_the_wait_ends() {
    let key = missing_key();
    let setup = setup_waiting(vec![soft(Config::default())], SHORT_DEVICE_WAIT);
    let broker = connect(&setup.registry, silent());
    let start = Instant::now();
    assert!(sign(&setup.signer, &key).is_none());
    assert!(start.elapsed() >= SHORT_DEVICE_WAIT);
    let received = wait_for_messages(&broker, 2);
    let DaemonMessage::Prompt(window) = &received[0] else {
        panic!("{received:?}");
    };
    assert!(matches!(window.kind, PromptKind::NoDevice { .. }));
    assert_eq!(received[1..], [DaemonMessage::Close { id: window.id }]);
}

#[test]
fn an_answer_to_the_missing_security_key_window_ends_the_wait() {
    for answer in [Answer::Cancelled, Answer::Denied, Answer::Unavailable] {
        let key = missing_key();
        let setup = setup_waiting(vec![soft(Config::default())], TIMEOUT);
        let given = answer.clone();
        let responder: Responder = Box::new(move |received: &Received| match &received.message {
            DaemonMessage::Prompt(prompt) => vec![BrokerMessage::Answer {
                id: prompt.id,
                answer: given.clone(),
            }],
            _ => Vec::new(),
        });
        let broker = connect(&setup.registry, responder);
        let start = Instant::now();
        assert!(sign(&setup.signer, &key).is_none());
        assert!(start.elapsed() < PROMPT_ANSWER_LIMIT, "{answer:?}");
        assert!(prompt_kinds(&broker)[0].starts_with("NoDevice"));
    }
}

#[test]
fn a_missing_security_key_without_a_prompt_service_fails_without_waiting() {
    let key = missing_key();
    let setup = setup_waiting(vec![soft(Config::default())], TIMEOUT);
    let start = Instant::now();
    assert!(sign(&setup.signer, &key).is_none());
    assert!(start.elapsed() < PROMPT_ANSWER_LIMIT);
}

const TICKET_PROGRAM: &str = "/run/current-system/sw/bin/ssh";
const TICKET_TTY: u32 = 34_816;
const TICKET_LIFETIME: Duration = Duration::from_secs(600);

struct OwnTerminal;

impl TerminalSource for OwnTerminal {
    fn terminal(
        &self,
        _pid: u32,
        _pidfd: std::os::fd::BorrowedFd<'_>,
    ) -> Result<Terminal, Refusal> {
        let pid = rustix::process::Pid::from_raw(i32::try_from(std::process::id()).unwrap());
        let leader =
            rustix::process::pidfd_open(pid.unwrap(), rustix::process::PidfdFlags::empty())
                .unwrap();
        Ok(Terminal {
            tty: TICKET_TTY,
            session: i32::try_from(std::process::id()).unwrap(),
            leader_start: 1,
            leader,
        })
    }
}

fn describing() -> Responder {
    Box::new(|received: &Received| match &received.message {
        DaemonMessage::Describe { id } => vec![BrokerMessage::Description(Description {
            id: *id,
            exe: Some(TICKET_PROGRAM.into()),
            display: false,
            tty_ok: true,
        })],
        _ => Vec::new(),
    })
}

fn sign_git(signer: &FidoSigner, key: &Arc<LoadedKey>, data: &[u8]) -> Option<Vec<u8>> {
    let (client, _ours) = UnixStream::pair().unwrap();
    let purpose = SignPurpose::Signature(SignedData::parse(data).unwrap());
    signer.sign(&SignRequest {
        key,
        client: Some(client.as_fd()),
        data,
        flags: 0,
        purpose: &purpose,
        peer: Peer {
            pid: std::process::id(),
            uid: 0,
            gid: 0,
        },
        forwarded_via: Vec::new(),
        session: &Session::default(),
    })
}

fn count(broker: &ScriptedBroker, wanted: fn(&DaemonMessage) -> bool) -> usize {
    broker
        .received()
        .iter()
        .filter(|message| wanted(message))
        .count()
}

fn wait_for_count(broker: &ScriptedBroker, wanted: fn(&DaemonMessage) -> bool, expected: usize) {
    let deadline = Instant::now() + TIMEOUT;
    while count(broker, wanted) < expected {
        assert!(Instant::now() < deadline, "{:?}", broker.received());
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn is_touch(message: &DaemonMessage) -> bool {
    matches!(message, DaemonMessage::Prompt(prompt) if prompt.kind == PromptKind::Touch)
}

fn is_ticket_use(message: &DaemonMessage) -> bool {
    matches!(message, DaemonMessage::TicketUsed(_))
}

#[test]
fn a_ticket_signs_again_without_a_touch_until_it_is_forgotten() {
    let device = soft(Config::default());
    let salt_secret = SaltSecret::from_bytes(&SALT);
    let key = loaded(key_file(&device, &salt_secret, false));
    let store = TicketStore::open().unwrap();
    let Setup { signer, registry } = setup(vec![device]);
    let tickets = Arc::new(
        Tickets::start(
            TicketPolicy {
                lifetime: TICKET_LIFETIME,
                purposes: vec![TicketPurpose::Signature(Some("git".into()))],
                programs: vec![TICKET_PROGRAM.into()],
                allow_forwarded: false,
            },
            store,
            Box::new(OwnTerminal),
        )
        .unwrap(),
    );
    let mut signer = signer;
    signer.set_tickets(Arc::clone(&tickets));
    let broker = connect(&registry, describing());
    let data = signed_data_for_message("git", HashAlgorithm::Sha512, MESSAGE);
    let blob = sign_git(&signer, &key, &data).unwrap();
    key.public_key.verify(&data, &blob).unwrap();
    assert_eq!(tickets.len(), 1);
    wait_for_count(&broker, is_touch, 1);
    let again = sign_git(&signer, &key, &data).unwrap();
    key.public_key.verify(&data, &again).unwrap();
    wait_for_count(&broker, is_ticket_use, 1);
    assert_eq!(count(&broker, is_touch), 1);
    let other = signed_data_for_message("file", HashAlgorithm::Sha512, MESSAGE);
    let file_blob = sign_git(&signer, &key, &other).unwrap();
    key.public_key.verify(&other, &file_blob).unwrap();
    wait_for_count(&broker, is_touch, 2);
    assert_eq!(signer.forget(Forget::All), 1);
    assert!(tickets.is_empty());
    sign_git(&signer, &key, &data).unwrap();
    wait_for_count(&broker, is_touch, 3);
    assert_eq!(count(&broker, is_ticket_use), 1);
}

#[test]
fn sk_keys_sign_without_a_salt_secret() {
    let device = soft(Config::default());
    let key = sk_key(&device, SK_FLAGS_TOUCH, None);
    let registry = BrokerRegistry::new();
    let signer = FidoSigner::with_salt(
        FidoManager::start().unwrap(),
        Arc::new(SoftSource(vec![device])),
        Arc::clone(&registry),
        Arc::new(SaltCell::new(None)),
        SignerConfig {
            touch_timeout: TIMEOUT,
            pin_timeout: TIMEOUT,
            device_wait: Duration::ZERO,
            probe_timeout: TIMEOUT,
        },
    );
    let _broker = connect(&registry, silent());
    let blob = sign(&signer, &key).unwrap();
    key.public_key.verify(MESSAGE, &blob).unwrap();
    let composite = soft(Config::default());
    let file = key_file(&composite, &SaltSecret::from_bytes(&SALT), false);
    assert!(sign(&signer, &loaded(file)).is_none());
}

fn mldsa87_p384_key(soft: &SharedSoft, salt_secret: &SaltSecret) -> Arc<LoadedKey> {
    let mut device = device(soft);
    let created = credential::make_credential(
        &mut device,
        &MakeCredential {
            rp_id: RP_ID,
            user_name: "test",
            exclude: &[],
            cred_protect: None,
            verification: Verification::Presence,
            hmac_secret_mc: None,
        },
        deadline(),
        &mut NoObserver,
    )
    .unwrap();
    let new = NewKeyFile::new(salt_secret).unwrap();
    let pending = new.prepare_wrap(salt_secret).unwrap();
    let agreement = pin::key_agreement(&mut device, PinProtocol::Two, deadline()).unwrap();
    let assertion = credential::get_assertion(
        &mut device,
        &GetAssertion {
            rp_id: RP_ID,
            credential_id: &created.credential_id,
            client_data_hash: None,
            user_presence: true,
            verification: Verification::Presence,
            hmac_secret: Some((&agreement, pending.salt.as_bytes())),
        },
        deadline(),
        &mut NoObserver,
    )
    .unwrap();
    let output = HmacSecretOutput::from_bytes(&assertion.hmac_secret_output.unwrap());
    let credential = Credential {
        rp_id: RP_ID.into(),
        credential_id: created.credential_id.into(),
        flags: WrapFlags::new(false, false),
        aaguid: created.aaguid,
        label: "Soft Key".into(),
    };
    let secret = Mldsa87P384Secret::from_bytes(&[0x66; mldsa87_p384::SECRET_LENGTH]).unwrap();
    let file = AnyKeyFile::from(
        new.finish(&secret, "signer@test", vec![(credential, pending, output)])
            .unwrap(),
    );
    Arc::new(LoadedKey {
        public_key: file.ssh_public_key(),
        comment: file.comment().to_owned(),
        stored: StoredKey::from(file),
        source: KeySource::State,
        path: PathBuf::new(),
        constraints: KeyConstraints::default(),
    })
}

#[test]
fn mldsa87_p384_keys_sign_with_a_touch() {
    let device = soft(Config::default());
    let salt_secret = SaltSecret::from_bytes(&SALT);
    let key = mldsa87_p384_key(&device, &salt_secret);
    assert_eq!(key.public_key.algorithm(), mldsa87_p384::ALGORITHM);
    let setup = setup(vec![device]);
    let broker = connect(&setup.registry, silent());
    let blob = sign(&setup.signer, &key).unwrap();
    key.public_key.verify(MESSAGE, &blob).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(prompt_kinds(&broker), ["Touch", "Close"]);
}

#[test]
fn mldsa87_p384_keys_need_the_salt_secret() {
    let device = soft(Config::default());
    let key = mldsa87_p384_key(&device, &SaltSecret::from_bytes(&SALT));
    let registry = BrokerRegistry::new();
    let signer = FidoSigner::with_salt(
        FidoManager::start().unwrap(),
        Arc::new(SoftSource(vec![device])),
        Arc::clone(&registry),
        Arc::new(SaltCell::new(None)),
        SignerConfig {
            touch_timeout: TIMEOUT,
            pin_timeout: TIMEOUT,
            device_wait: Duration::ZERO,
            probe_timeout: TIMEOUT,
        },
    );
    let _broker = connect(&registry, silent());
    assert!(sign(&signer, &key).is_none());
}

#[test]
fn a_ticket_signs_mldsa87_p384_keys_again_without_a_touch() {
    let device = soft(Config::default());
    let salt_secret = SaltSecret::from_bytes(&SALT);
    let key = mldsa87_p384_key(&device, &salt_secret);
    let store = TicketStore::open().unwrap();
    let Setup { signer, registry } = setup(vec![device]);
    let tickets = Arc::new(
        Tickets::start(
            TicketPolicy {
                lifetime: TICKET_LIFETIME,
                purposes: vec![TicketPurpose::Signature(Some("git".into()))],
                programs: vec![TICKET_PROGRAM.into()],
                allow_forwarded: false,
            },
            store,
            Box::new(OwnTerminal),
        )
        .unwrap(),
    );
    let mut signer = signer;
    signer.set_tickets(Arc::clone(&tickets));
    let broker = connect(&registry, describing());
    let data = signed_data_for_message("git", HashAlgorithm::Sha512, MESSAGE);
    let blob = sign_git(&signer, &key, &data).unwrap();
    key.public_key.verify(&data, &blob).unwrap();
    assert_eq!(tickets.len(), 1);
    wait_for_count(&broker, is_touch, 1);
    let again = sign_git(&signer, &key, &data).unwrap();
    key.public_key.verify(&data, &again).unwrap();
    wait_for_count(&broker, is_ticket_use, 1);
    assert_eq!(count(&broker, is_touch), 1);
}

#[test]
fn a_ticket_of_the_wrong_length_is_discarded_and_a_touch_signs() {
    let device = soft(Config::default());
    let salt_secret = SaltSecret::from_bytes(&SALT);
    let key = mldsa87_p384_key(&device, &salt_secret);
    let store = TicketStore::open().unwrap();
    let Setup { signer, registry } = setup(vec![device]);
    let tickets = Arc::new(
        Tickets::start(
            TicketPolicy {
                lifetime: TICKET_LIFETIME,
                purposes: vec![TicketPurpose::Signature(Some("git".into()))],
                programs: vec![TICKET_PROGRAM.into()],
                allow_forwarded: false,
            },
            store,
            Box::new(OwnTerminal),
        )
        .unwrap(),
    );
    let data = signed_data_for_message("git", HashAlgorithm::Sha512, MESSAGE);
    let purpose = SignPurpose::Signature(SignedData::parse(&data).unwrap());
    let session = Session::default();
    let own = rustix::process::Pid::from_raw(i32::try_from(std::process::id()).unwrap());
    let pidfd =
        rustix::process::pidfd_open(own.unwrap(), rustix::process::PidfdFlags::empty()).unwrap();
    let prepared = tickets
        .prepare(
            &TicketRequest {
                key: &key,
                fingerprint: key.public_key.fingerprint(),
                purpose: &purpose,
                session: &session,
                pid: std::process::id(),
                pidfd: pidfd.as_fd(),
            },
            || {
                Some(Description {
                    id: 0,
                    exe: Some(TICKET_PROGRAM.into()),
                    display: false,
                    tty_ok: true,
                })
            },
        )
        .unwrap();
    assert!(tickets.grant(&prepared, &[0x11; crate::keyring::SEED_LENGTH]));
    let mut signer = signer;
    signer.set_tickets(Arc::clone(&tickets));
    let broker = connect(&registry, describing());
    let blob = sign_git(&signer, &key, &data).unwrap();
    key.public_key.verify(&data, &blob).unwrap();
    wait_for_count(&broker, is_touch, 1);
    assert_eq!(count(&broker, is_ticket_use), 0);
    assert_eq!(tickets.len(), 1);
    let again = sign_git(&signer, &key, &data).unwrap();
    key.public_key.verify(&data, &again).unwrap();
    wait_for_count(&broker, is_ticket_use, 1);
    assert_eq!(count(&broker, is_touch), 1);
}

const SELECTION_COMMAND: u8 = 0x0b;
const FIRST_PIN: &[u8] = b"135790";
const SECOND_PIN: &[u8] = b"246802";

struct UntouchedGate(SharedSoft);

impl Transport for UntouchedGate {
    fn send(&mut self, packet: &Packet) -> std::io::Result<()> {
        if packet[INIT_COMMAND_OFFSET] == CBOR_INIT_COMMAND {
            self.0.0.lock().unwrap().behaviour = if packet[INIT_PAYLOAD_OFFSET] == SELECTION_COMMAND
            {
                Behaviour::WaitForTouch
            } else {
                Behaviour::Answer
            };
        }
        self.0.send(packet)
    }

    fn receive(&mut self, deadline: Instant) -> std::io::Result<Option<Packet>> {
        self.0.receive(deadline)
    }
}

struct TouchedSecondSource {
    untouched: SharedSoft,
    touched: SharedSoft,
}

impl DeviceSource for TouchedSecondSource {
    fn open(&self, deadline: Instant) -> Vec<Candidate> {
        let untouched: AnyTransport = Box::new(UntouchedGate(self.untouched.clone()));
        let touched: AnyTransport = Box::new(self.touched.clone());
        [("untouched", untouched), ("touched", touched)]
            .into_iter()
            .filter_map(|(name, transport)| open_candidate(name.into(), transport, deadline).ok())
            .collect()
    }
}

struct UntouchedSource(Vec<SharedSoft>);

impl DeviceSource for UntouchedSource {
    fn open(&self, deadline: Instant) -> Vec<Candidate> {
        self.0
            .iter()
            .enumerate()
            .filter_map(|(index, device)| {
                let transport: AnyTransport = Box::new(UntouchedGate(device.clone()));
                open_candidate(format!("untouched {index}"), transport, deadline).ok()
            })
            .collect()
    }
}

fn with_given_pin(given: &[u8]) -> SharedSoft {
    let device = soft(Config::default());
    {
        let mut opened = super::signer_tests::device(&device);
        pin::set_pin(&mut opened, PinProtocol::Two, given, deadline()).unwrap();
    }
    device
}

fn create_request(user_verification: bool) -> CreateRequest<'static> {
    CreateRequest {
        comment: "chosen@test",
        minimum_devices: 2,
        user_verification,
        salt_secret: Arc::new(SaltSecret::from_bytes(&SALT)),
        peer: Peer {
            pid: std::process::id(),
            uid: 0,
            gid: 0,
        },
        client: None,
    }
}

#[test]
fn keygen_asks_the_pin_of_the_touched_security_key_first() {
    let untouched = with_given_pin(FIRST_PIN);
    let touched = with_given_pin(SECOND_PIN);
    let setup = setup_with(Arc::new(TouchedSecondSource {
        untouched: untouched.clone(),
        touched,
    }));
    let pins_asked = AtomicUsize::new(0);
    let broker = connect(
        &setup.registry,
        Box::new(move |received: &Received| match &received.message {
            DaemonMessage::Prompt(prompt) if matches!(prompt.kind, PromptKind::Pin { .. }) => {
                let given = match pins_asked.fetch_add(1, Ordering::SeqCst) {
                    0 => SECOND_PIN,
                    _ => FIRST_PIN,
                };
                vec![BrokerMessage::Answer {
                    id: prompt.id,
                    answer: Answer::Pin(given.to_vec().into()),
                }]
            }
            _ => Vec::new(),
        }),
    );
    let created = enroll::create(
        &setup.signer,
        &create_request(true),
        Mldsa44Ed25519Seed::generate().unwrap(),
    )
    .unwrap();
    let labels: Vec<String> = created
        .file
        .wraps()
        .iter()
        .map(|wrap| wrap.credential.label.to_string())
        .collect();
    assert_eq!(labels, ["touched", "untouched"]);
    let kinds = prompt_kinds(&broker);
    assert_eq!(kinds[0], "Select");
    assert_eq!(kinds.iter().filter(|kind| *kind == "Select").count(), 1);
    let first_pin = kinds
        .iter()
        .position(|kind| kind.starts_with("Pin"))
        .unwrap();
    assert!(first_pin > 0);
    assert!(untouched.0.lock().unwrap().cancel_count > 0);
}

#[test]
fn keygen_stops_when_the_choice_of_the_security_key_is_cancelled() {
    let setup = setup_with(Arc::new(UntouchedSource(vec![
        with_given_pin(FIRST_PIN),
        with_given_pin(SECOND_PIN),
    ])));
    let broker = connect(
        &setup.registry,
        Box::new(|received: &Received| match &received.message {
            DaemonMessage::Prompt(prompt) if prompt.kind == PromptKind::Select => {
                vec![BrokerMessage::Answer {
                    id: prompt.id,
                    answer: Answer::Cancelled,
                }]
            }
            _ => Vec::new(),
        }),
    );
    let error = enroll::create(
        &setup.signer,
        &create_request(true),
        Mldsa44Ed25519Seed::generate().unwrap(),
    )
    .unwrap_err()
    .to_string();
    assert!(error.contains(&SignError::Declined.to_string()), "{error}");
    assert_eq!(prompt_kinds(&broker)[0], "Select");
    assert!(
        !prompt_kinds(&broker)
            .iter()
            .any(|kind| kind.starts_with("Pin"))
    );
}

#[test]
fn keygen_asks_to_choose_before_each_pin_while_two_security_keys_remain() {
    let setup = setup(vec![
        with_given_pin(FIRST_PIN),
        with_given_pin(FIRST_PIN),
        with_given_pin(FIRST_PIN),
    ]);
    let broker = connect(
        &setup.registry,
        Box::new(|received: &Received| match &received.message {
            DaemonMessage::Prompt(prompt) if matches!(prompt.kind, PromptKind::Pin { .. }) => {
                vec![BrokerMessage::Answer {
                    id: prompt.id,
                    answer: Answer::Pin(FIRST_PIN.to_vec().into()),
                }]
            }
            _ => Vec::new(),
        }),
    );
    let created = enroll::create(
        &setup.signer,
        &create_request(true),
        Mldsa44Ed25519Seed::generate().unwrap(),
    )
    .unwrap();
    assert_eq!(created.file.wraps().len(), 3);
    let kinds = prompt_kinds(&broker);
    assert_eq!(kinds.iter().filter(|kind| *kind == "Select").count(), 2);
    let selects: Vec<usize> = kinds
        .iter()
        .enumerate()
        .filter(|(_, kind)| *kind == "Select")
        .map(|(index, _)| index)
        .collect();
    let pins: Vec<usize> = kinds
        .iter()
        .enumerate()
        .filter(|(_, kind)| kind.starts_with("Pin"))
        .map(|(index, _)| index)
        .collect();
    assert!(selects[0] < pins[0], "{kinds:?}");
    assert!(pins[0] < selects[1] && selects[1] < pins[1], "{kinds:?}");
}

#[test]
fn keygen_without_pins_does_not_ask_to_choose() {
    let setup = setup(vec![soft(Config::default()), soft(Config::default())]);
    let broker = connect(&setup.registry, silent());
    let created = enroll::create(
        &setup.signer,
        &create_request(false),
        Mldsa44Ed25519Seed::generate().unwrap(),
    )
    .unwrap();
    assert_eq!(created.file.wraps().len(), 2);
    assert!(!prompt_kinds(&broker).iter().any(|kind| kind == "Select"));
}
