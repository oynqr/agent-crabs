#![forbid(unsafe_code)]

use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use agent_crabs::composite::mldsa44_ed25519::Mldsa44Ed25519Seed;
use agent_crabs::ctap::credential::{
    self, CRED_PROTECT_UV_OPTIONAL_WITH_LIST, GetAssertion, HMAC_SECRET_LENGTH, MakeCredential,
    Verification,
};
use agent_crabs::ctap::device::{CtapError, STATUS_PIN_INVALID};
use agent_crabs::ctap::hidraw::{self, HidrawTransport};
use agent_crabs::ctap::info::OptionState;
use agent_crabs::ctap::pin::{
    self, PERMISSION_GET_ASSERTION, PERMISSION_MAKE_CREDENTIAL, Permissions, PinProtocol, PinToken,
};
use agent_crabs::ctap::select::{self, UvPlan};
use agent_crabs::ctap::{Device, Info, NoObserver, get_info};
use agent_crabs::keyfile::{
    self, Credential, HmacSecretOutput, KeyFile, NewKeyFile, SaltSecret, WrapFlags,
};

const PIN: &[u8] = b"246813";
const WRONG_PIN: &[u8] = b"000000";
const TIMEOUT: Duration = Duration::from_secs(20);

fn deadline() -> Instant {
    Instant::now() + TIMEOUT
}

fn open() -> (Device<HidrawTransport>, Info) {
    let entries = hidraw::enumerate().unwrap();
    let entry = entries.first().expect("a FIDO security key is present");
    let transport = HidrawTransport::open(&entry.path).unwrap();
    let mut device = Device::open(transport, deadline()).unwrap();
    let info = get_info(&mut device, deadline()).unwrap();
    (device, info)
}

fn token(device: &mut Device<HidrawTransport>, protocol: PinProtocol) -> PinToken {
    let permissions = Permissions {
        permissions: PERMISSION_MAKE_CREDENTIAL | PERMISSION_GET_ASSERTION,
        rp_id: keyfile::RP_ID,
    };
    pin::pin_token(device, protocol, PIN, Some(permissions), deadline()).unwrap()
}

fn hmac_secret(
    device: &mut Device<HidrawTransport>,
    protocol: PinProtocol,
    credential_id: &[u8],
    salt: &[u8; HMAC_SECRET_LENGTH],
) -> HmacSecretOutput {
    let pin_token = token(device, protocol);
    let agreement = pin::key_agreement(device, protocol, deadline()).unwrap();
    let request = GetAssertion {
        rp_id: keyfile::RP_ID,
        credential_id,
        client_data_hash: None,
        user_presence: true,
        verification: Verification::Token(&pin_token),
        hmac_secret: Some((&agreement, salt)),
    };
    let assertion =
        credential::get_assertion(device, &request, deadline(), &mut NoObserver).unwrap();
    assert!(assertion.user_present());
    assert!(assertion.user_verified());
    HmacSecretOutput::from_bytes(&assertion.hmac_secret_output.unwrap())
}

fn shared_hmac_secret(
    device: &mut Device<HidrawTransport>,
    info: &Info,
    protocol: PinProtocol,
    credential_id: &[u8],
    salt: &[u8; HMAC_SECRET_LENGTH],
) -> HmacSecretOutput {
    let agreement = pin::key_agreement(device, protocol, deadline()).unwrap();
    let permissions = Permissions {
        permissions: PERMISSION_GET_ASSERTION,
        rp_id: keyfile::RP_ID,
    };
    let pin_token =
        pin::pin_token_for(device, info, &agreement, PIN, permissions, deadline()).unwrap();
    let request = GetAssertion {
        rp_id: keyfile::RP_ID,
        credential_id,
        client_data_hash: None,
        user_presence: true,
        verification: Verification::Token(&pin_token),
        hmac_secret: Some((&agreement, salt)),
    };
    let assertion =
        credential::get_assertion(device, &request, deadline(), &mut NoObserver).unwrap();
    assert!(assertion.user_verified());
    HmacSecretOutput::from_bytes(&assertion.hmac_secret_output.unwrap())
}

#[test]
#[ignore = "needs a FIDO2 security key, run in the vm-ctap check"]
fn a_real_security_key_protects_a_key_file() {
    let (mut device, info) = open();
    assert!(info.supports_hmac_secret(), "{info:?}");
    let protocol = PinProtocol::preferred(&info.pin_protocols).unwrap();
    if info.client_pin != OptionState::Enabled {
        pin::set_pin(&mut device, protocol, PIN, deadline()).unwrap();
    }
    let info = get_info(&mut device, deadline()).unwrap();
    assert_eq!(
        select::verification_plan(&info, true),
        Ok(UvPlan::Pin(protocol))
    );
    select::wait_for_touch(&mut device, &info, deadline(), &mut NoObserver).unwrap();

    let retries = pin::pin_retries(&mut device, protocol, deadline()).unwrap();
    let error = pin::pin_token(&mut device, protocol, WRONG_PIN, None, deadline()).unwrap_err();
    assert!(
        matches!(error, CtapError::Status(STATUS_PIN_INVALID)),
        "{error:?}"
    );
    let after = pin::pin_retries(&mut device, protocol, deadline()).unwrap();
    assert_eq!(after.retries + 1, retries.retries);

    let salt_secret = SaltSecret::generate().unwrap();
    let new = NewKeyFile::new(&salt_secret).unwrap();
    let pending = new.prepare_wrap(&salt_secret).unwrap();
    let pin_token = token(&mut device, protocol);
    let request = MakeCredential {
        rp_id: keyfile::RP_ID,
        user_name: "agent-crabs test",
        exclude: &[],
        cred_protect: info
            .credential_protect
            .then_some(CRED_PROTECT_UV_OPTIONAL_WITH_LIST),
        verification: Verification::Token(&pin_token),
        hmac_secret_mc: None,
    };
    let created =
        credential::make_credential(&mut device, &request, deadline(), &mut NoObserver).unwrap();
    assert!(created.user_verified);
    let credential_id = created.credential_id.clone();

    let unknown = [7; 64];
    let ids: [&[u8]; 2] = [&unknown, &credential_id];
    let found = select::find_credential(
        &mut device,
        &info,
        keyfile::RP_ID,
        &ids,
        deadline(),
        &mut NoObserver,
    )
    .unwrap();
    assert_eq!(found, Some(1));

    let output = hmac_secret(
        &mut device,
        protocol,
        &credential_id,
        pending.salt.as_bytes(),
    );
    let seed = Mldsa44Ed25519Seed::generate().unwrap();
    let wrap_credential = Credential {
        rp_id: keyfile::RP_ID.into(),
        credential_id: credential_id.clone().into(),
        flags: WrapFlags::new(true, false),
        aaguid: created.aaguid,
        label: "CanoKey".into(),
    };
    let file = new
        .finish(&seed, "test@vm", vec![(wrap_credential, pending, output)])
        .unwrap();
    let file = KeyFile::from_armored(&file.to_armored()).unwrap();
    let salt = file.salt(&salt_secret, 0).unwrap();
    let output = hmac_secret(&mut device, protocol, &credential_id, salt.as_bytes());
    let decrypted = file.decrypt(0, &output).unwrap();
    assert_eq!(decrypted.as_bytes(), seed.as_bytes());
    let shared = shared_hmac_secret(
        &mut device,
        &info,
        protocol,
        &credential_id,
        salt.as_bytes(),
    );
    let decrypted = file.decrypt(0, &shared).unwrap();
    assert_eq!(decrypted.as_bytes(), seed.as_bytes());

    let hash = [5; credential::CLIENT_DATA_HASH_LENGTH];
    let request = GetAssertion {
        rp_id: keyfile::RP_ID,
        credential_id: &credential_id,
        client_data_hash: Some(&hash),
        user_presence: true,
        verification: Verification::Presence,
        hmac_secret: None,
    };
    let assertion =
        credential::get_assertion(&mut device, &request, deadline(), &mut NoObserver).unwrap();
    assert!(assertion.user_present());
    assert_ne!(assertion.signature, Vec::<u8>::new());

    let mut candidates = vec![(device, info)];
    let winner = select::touch_race(&mut candidates, deadline(), &AtomicBool::new(false)).unwrap();
    assert_eq!(winner, 0);
}
