#![forbid(unsafe_code)]

use std::hint::black_box;
use std::time::{Duration, Instant};

use agent_crabs::ctap::cbor;
use agent_crabs::ctap::credential::{
    self, CRED_PROTECT_UV_OPTIONAL_WITH_LIST, GetAssertion, HMAC_SECRET_LENGTH, MakeCredential,
    Verification,
};
use agent_crabs::ctap::device::{Device, NoObserver};
use agent_crabs::ctap::emulator::{Config, Emulator};
use agent_crabs::ctap::hid::{self, Command, Reassembler};
use agent_crabs::ctap::pin::{
    self, PERMISSION_GET_ASSERTION, PERMISSION_MAKE_CREDENTIAL, Permissions, PinProtocol,
};
use agent_crabs::ctap::soft::{Behaviour, SoftAuthenticator};
use criterion::{Criterion, criterion_group, criterion_main};

const RP_ID: &str = "agent-crabs";
const PIN: &[u8] = b"123456";
const SALT: [u8; HMAC_SECRET_LENGTH] = [7; HMAC_SECRET_LENGTH];
const CHANNEL: u32 = 0x0102_0304;
const LARGE_PAYLOAD_LENGTH: usize = 1024;
const TIMEOUT: Duration = Duration::from_secs(5);

fn deadline() -> Instant {
    Instant::now() + TIMEOUT
}

fn framing(criterion: &mut Criterion) {
    let payload = vec![0xa5; LARGE_PAYLOAD_LENGTH];
    let packets = hid::fragment(CHANNEL, Command::Cbor, &payload).unwrap();
    criterion.bench_function("ctaphid/fragment", |bench| {
        bench.iter(|| black_box(hid::fragment(CHANNEL, Command::Cbor, black_box(&payload))));
    });
    criterion.bench_function("ctaphid/reassemble", |bench| {
        bench.iter(|| {
            let mut reassembler = Reassembler::default();
            let mut message = None;
            for packet in &packets {
                message = reassembler.push(CHANNEL, black_box(packet)).unwrap();
            }
            black_box(message.unwrap())
        });
    });
}

fn encoding(criterion: &mut Criterion) {
    let info = Emulator::new(Config::default()).info();
    let encoded = cbor::encode(&info);
    criterion.bench_function("cbor/encode_info", |bench| {
        bench.iter(|| black_box(cbor::encode(black_box(&info))));
    });
    criterion.bench_function("cbor/decode_info", |bench| {
        bench.iter(|| black_box(cbor::decode(black_box(&encoded)).unwrap()));
    });
}

fn assertions(criterion: &mut Criterion) {
    let protocol = PinProtocol::Two;
    let mut device = Device::open(
        SoftAuthenticator::with_config(Behaviour::Answer, Config::default()),
        deadline(),
    )
    .unwrap();
    pin::set_pin(&mut device, protocol, PIN, deadline()).unwrap();
    let permissions = Permissions {
        permissions: PERMISSION_MAKE_CREDENTIAL | PERMISSION_GET_ASSERTION,
        rp_id: RP_ID,
    };
    let token = pin::pin_token(&mut device, protocol, PIN, Some(permissions), deadline()).unwrap();
    let request = MakeCredential {
        rp_id: RP_ID,
        user_name: "bench@agent-crabs",
        exclude: &[],
        cred_protect: Some(CRED_PROTECT_UV_OPTIONAL_WITH_LIST),
        verification: Verification::Token(&token),
        hmac_secret_mc: None,
    };
    let created =
        credential::make_credential(&mut device, &request, deadline(), &mut NoObserver).unwrap();
    criterion.bench_function("ctap/key_agreement", |bench| {
        bench.iter(|| black_box(pin::key_agreement(&mut device, protocol, deadline()).unwrap()));
    });
    criterion.bench_function("ctap/hmac_secret_assertion", |bench| {
        bench.iter(|| {
            let agreement = pin::key_agreement(&mut device, protocol, deadline()).unwrap();
            let request = GetAssertion {
                rp_id: RP_ID,
                credential_id: &created.credential_id,
                client_data_hash: None,
                user_presence: true,
                verification: Verification::Token(&token),
                hmac_secret: Some((&agreement, &SALT)),
            };
            black_box(
                credential::get_assertion(&mut device, &request, deadline(), &mut NoObserver)
                    .unwrap(),
            )
        });
    });
    let unlock_permissions = Permissions {
        permissions: PERMISSION_GET_ASSERTION,
        rp_id: RP_ID,
    };
    criterion.bench_function("ctap/unlock_with_two_agreements", |bench| {
        bench.iter(|| {
            let unlock_token = pin::pin_token(
                &mut device,
                protocol,
                PIN,
                Some(unlock_permissions),
                deadline(),
            )
            .unwrap();
            let agreement = pin::key_agreement(&mut device, protocol, deadline()).unwrap();
            let request = GetAssertion {
                rp_id: RP_ID,
                credential_id: &created.credential_id,
                client_data_hash: None,
                user_presence: true,
                verification: Verification::Token(&unlock_token),
                hmac_secret: Some((&agreement, &SALT)),
            };
            black_box(
                credential::get_assertion(&mut device, &request, deadline(), &mut NoObserver)
                    .unwrap(),
            )
        });
    });
    criterion.bench_function("ctap/unlock_with_one_agreement", |bench| {
        bench.iter(|| {
            let agreement = pin::key_agreement(&mut device, protocol, deadline()).unwrap();
            let unlock_token = pin::pin_token_with(
                &mut device,
                &agreement,
                PIN,
                Some(unlock_permissions),
                deadline(),
            )
            .unwrap();
            let request = GetAssertion {
                rp_id: RP_ID,
                credential_id: &created.credential_id,
                client_data_hash: None,
                user_presence: true,
                verification: Verification::Token(&unlock_token),
                hmac_secret: Some((&agreement, &SALT)),
            };
            black_box(
                credential::get_assertion(&mut device, &request, deadline(), &mut NoObserver)
                    .unwrap(),
            )
        });
    });
}

criterion_group!(benches, framing, encoding, assertions);
criterion_main!(benches);
