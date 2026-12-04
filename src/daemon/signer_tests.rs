use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::fido::{AnyTransport, Candidate, DeviceSource, FidoManager, open_candidate};
use super::keys::{KeySource, LoadedKey, StoredKey};
use super::peer::Peer;
use super::server::{SignRequest, Signer};
use super::signer::{FidoSigner, SignerConfig};
use crate::agent::SignPurpose;
use crate::composite::CompositeSeed;
use crate::ctap::credential::{self, GetAssertion, MakeCredential, Verification};
use crate::ctap::emulator::Config;
use crate::ctap::hid::Packet;
use crate::ctap::pin::{self, PinProtocol};
use crate::ctap::soft::{Behaviour, SoftAuthenticator};
use crate::ctap::{Device, NoObserver, Transport};
use crate::key::PublicKey;
use crate::keyfile::{
    Credential, HmacSecretOutput, KeyFile, NewKeyFile, RP_ID, SECRET_LENGTH, SaltSecret, WrapFlags,
};
use crate::prompt::scripted::{Received, Responder, ScriptedBroker};
use crate::prompt::{Answer, BrokerMessage, BrokerRegistry, DaemonMessage, PromptKind};

const SALT: [u8; SECRET_LENGTH] = [0x55; SECRET_LENGTH];
const PIN: &[u8] = b"4711";
const WRONG_PIN: &[u8] = b"0000";
const MESSAGE: &[u8] = b"data to sign";
const TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone)]
struct SharedSoft(Arc<Mutex<SoftAuthenticator>>);

impl Transport for SharedSoft {
    fn send(&mut self, packet: &Packet) -> std::io::Result<()> {
        self.0.lock().unwrap().send(packet)
    }

    fn receive(&mut self, deadline: Instant) -> std::io::Result<Option<Packet>> {
        self.0.lock().unwrap().receive(deadline)
    }
}

struct SoftSource(Vec<SharedSoft>);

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

fn soft(config: Config) -> SharedSoft {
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
        &CompositeSeed::from_bytes(&[0x66; 64]),
        "signer@test",
        vec![(credential, pending, output)],
    )
    .unwrap()
}

fn loaded(file: KeyFile) -> Arc<LoadedKey> {
    Arc::new(LoadedKey {
        public_key: PublicKey::MlDsa44Ed25519(file.public_key().clone()),
        comment: file.comment().to_owned(),
        stored: StoredKey::Composite(Box::new(file)),
        source: KeySource::State,
        path: PathBuf::new(),
    })
}

struct Setup {
    signer: FidoSigner,
    registry: Arc<BrokerRegistry>,
}

fn setup(devices: Vec<SharedSoft>) -> Setup {
    let registry = BrokerRegistry::new();
    let signer = FidoSigner::new(
        FidoManager::start().unwrap(),
        Arc::new(SoftSource(devices)),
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

fn connect(registry: &Arc<BrokerRegistry>, responder: Responder) -> ScriptedBroker {
    let (daemon, broker) = UnixStream::pair().unwrap();
    let scripted = ScriptedBroker::start(broker, responder).unwrap();
    registry.register(daemon, deadline()).unwrap();
    scripted
}

fn sign(signer: &FidoSigner, key: &Arc<LoadedKey>) -> Option<Vec<u8>> {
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
    })
}

fn prompt_kinds(broker: &ScriptedBroker) -> Vec<String> {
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

fn silent() -> Responder {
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
    std::thread::sleep(Duration::from_millis(100));
    let kinds = prompt_kinds(&broker);
    assert_eq!(kinds.len(), 1, "{kinds:?}");
    assert!(kinds[0].contains("Soft Key"), "{kinds:?}");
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
