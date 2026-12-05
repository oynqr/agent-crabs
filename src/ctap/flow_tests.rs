use std::time::{Duration, Instant};

use ed25519_dalek::{Signature, VerifyingKey};

use super::cbor::Value;
use super::credential::{
    self, Assertion, CLIENT_DATA_HASH_LENGTH, CRED_PROTECT_UV_OPTIONAL_WITH_LIST,
    CRED_PROTECT_UV_REQUIRED, GetAssertion, HMAC_SECRET_LENGTH, MakeCredential, NewCredential,
    Verification, parse_authenticator_data, rp_id_hash,
};
use super::device::{
    CtapError, Device, NoObserver, STATUS_CREDENTIAL_EXCLUDED, STATUS_NO_CREDENTIALS,
    STATUS_OPERATION_DENIED, STATUS_PIN_AUTH_BLOCKED, STATUS_PIN_BLOCKED, STATUS_PIN_INVALID,
    STATUS_PIN_NOT_SET, STATUS_PIN_REQUIRED,
};
use super::emulator::{
    Config, MAXIMUM_PIN_RETRIES, MISMATCHES_BEFORE_POWER_CYCLE, STATUS_LIMIT_EXCEEDED,
};
use super::get_info;
use super::info::OptionState;
use super::pin::{
    self, COSE_X, PERMISSION_GET_ASSERTION, PERMISSION_MAKE_CREDENTIAL, Permissions, PinProtocol,
    PinToken,
};
use super::soft::{Behaviour, SoftAuthenticator};

const RP_ID: &str = "agent-crabs";
const PIN: &[u8] = b"123456";
const SALT: [u8; HMAC_SECRET_LENGTH] = [7; HMAC_SECRET_LENGTH];
const OTHER_SALT: [u8; HMAC_SECRET_LENGTH] = [8; HMAC_SECRET_LENGTH];

type Soft = Device<SoftAuthenticator>;

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

fn open(config: Config) -> Soft {
    Device::open(
        SoftAuthenticator::with_config(Behaviour::Answer, config),
        deadline(),
    )
    .unwrap()
}

fn protocol_config(protocol: PinProtocol) -> Config {
    Config {
        pin_protocols: vec![protocol.number()],
        ..Config::default()
    }
}

fn status(error: &CtapError) -> u8 {
    match error {
        CtapError::Status(code) => *code,
        other => panic!("expected a CTAP status, got {other:?}"),
    }
}

fn enroll(
    device: &mut Soft,
    verification: Verification<'_>,
    cred_protect: u64,
    exclude: &[&[u8]],
) -> Result<NewCredential, CtapError> {
    let request = MakeCredential {
        rp_id: RP_ID,
        user_name: "user@host",
        exclude,
        cred_protect: Some(cred_protect),
        verification,
        hmac_secret_mc: None,
    };
    credential::make_credential(device, &request, deadline(), &mut NoObserver)
}

fn assert_with(
    device: &mut Soft,
    protocol: PinProtocol,
    credential_id: &[u8],
    verification: Verification<'_>,
    salt: &[u8; HMAC_SECRET_LENGTH],
) -> Result<Assertion, CtapError> {
    let agreement = pin::key_agreement(device, protocol, deadline())?;
    let request = GetAssertion {
        rp_id: RP_ID,
        credential_id,
        client_data_hash: None,
        user_presence: true,
        verification,
        hmac_secret: Some((&agreement, salt)),
    };
    let assertion = credential::get_assertion(device, &request, deadline(), &mut NoObserver)?;
    assert!(assertion.user_present());
    assert!(assertion.hmac_secret_output.is_some());
    Ok(assertion)
}

fn token(device: &mut Soft, protocol: PinProtocol) -> Result<PinToken, CtapError> {
    let permissions = Permissions {
        permissions: PERMISSION_MAKE_CREDENTIAL | PERMISSION_GET_ASSERTION,
        rp_id: RP_ID,
    };
    pin::pin_token(device, protocol, PIN, Some(permissions), deadline())
}

#[test]
fn hmac_secret_is_stable_without_a_pin() {
    let mut device = open(Config::default());
    let created = enroll(
        &mut device,
        Verification::Presence,
        CRED_PROTECT_UV_OPTIONAL_WITH_LIST,
        &[],
    )
    .unwrap();
    assert!(!created.user_verified);
    assert_eq!(
        created.cred_protect,
        Some(CRED_PROTECT_UV_OPTIONAL_WITH_LIST)
    );
    assert_eq!(created.aaguid, super::soft::SOFT_AAGUID);
    let id = created.credential_id;
    let first = assert_with(
        &mut device,
        PinProtocol::Two,
        &id,
        Verification::Presence,
        &SALT,
    )
    .unwrap();
    let second = assert_with(
        &mut device,
        PinProtocol::Two,
        &id,
        Verification::Presence,
        &SALT,
    )
    .unwrap();
    let other = assert_with(
        &mut device,
        PinProtocol::Two,
        &id,
        Verification::Presence,
        &OTHER_SALT,
    )
    .unwrap();
    assert_eq!(first.hmac_secret_output, second.hmac_secret_output);
    assert_ne!(first.hmac_secret_output, other.hmac_secret_output);
    assert!(!first.user_verified());
    assert_eq!(device.transport_mut().emulator.touches, 4);
}

#[test]
fn both_pin_protocols_give_tokens_and_verified_outputs() {
    for protocol in [PinProtocol::One, PinProtocol::Two] {
        let mut device = open(protocol_config(protocol));
        assert_eq!(
            status(&token(&mut device, protocol).unwrap_err()),
            STATUS_PIN_NOT_SET
        );
        pin::set_pin(&mut device, protocol, PIN, deadline()).unwrap();
        let info = get_info(&mut device, deadline()).unwrap();
        assert_eq!(info.client_pin, OptionState::Enabled);
        let pin_token = token(&mut device, protocol).unwrap();
        let created = enroll(
            &mut device,
            Verification::Token(&pin_token),
            CRED_PROTECT_UV_REQUIRED,
            &[],
        )
        .unwrap();
        assert!(created.user_verified);
        let id = created.credential_id;
        let verified = assert_with(
            &mut device,
            protocol,
            &id,
            Verification::Token(&pin_token),
            &SALT,
        )
        .unwrap();
        assert!(verified.user_verified());
        let again = token(&mut device, protocol).unwrap();
        let repeated = assert_with(
            &mut device,
            protocol,
            &id,
            Verification::Token(&again),
            &SALT,
        )
        .unwrap();
        assert_eq!(verified.hmac_secret_output, repeated.hmac_secret_output);
        let error =
            assert_with(&mut device, protocol, &id, Verification::Presence, &SALT).unwrap_err();
        assert_eq!(status(&error), STATUS_NO_CREDENTIALS);
    }
}

#[test]
fn outputs_with_and_without_verification_differ() {
    let mut device = open(Config::default());
    pin::set_pin(&mut device, PinProtocol::Two, PIN, deadline()).unwrap();
    let created = enroll(
        &mut device,
        Verification::Presence,
        CRED_PROTECT_UV_OPTIONAL_WITH_LIST,
        &[],
    )
    .unwrap();
    let id = created.credential_id;
    let pin_token = token(&mut device, PinProtocol::Two).unwrap();
    let verified = assert_with(
        &mut device,
        PinProtocol::Two,
        &id,
        Verification::Token(&pin_token),
        &SALT,
    )
    .unwrap();
    let unverified = assert_with(
        &mut device,
        PinProtocol::Two,
        &id,
        Verification::Presence,
        &SALT,
    )
    .unwrap();
    assert_ne!(verified.hmac_secret_output, unverified.hmac_secret_output);
}

#[test]
fn wrong_pins_count_down_and_block() {
    let mut device = open(Config::default());
    pin::set_pin(&mut device, PinProtocol::Two, PIN, deadline()).unwrap();
    let wrong = |device: &mut Soft| {
        status(&pin::pin_token(device, PinProtocol::Two, b"000000", None, deadline()).unwrap_err())
    };
    let mut remaining = MAXIMUM_PIN_RETRIES;
    loop {
        for attempt in 1..=MISMATCHES_BEFORE_POWER_CYCLE {
            let code = wrong(&mut device);
            remaining -= 1;
            let retries = pin::pin_retries(&mut device, PinProtocol::Two, deadline()).unwrap();
            assert_eq!(retries.retries, remaining);
            if remaining == 0 {
                assert_eq!(code, STATUS_PIN_BLOCKED);
                assert_eq!(
                    status(&token(&mut device, PinProtocol::Two).unwrap_err()),
                    STATUS_PIN_BLOCKED
                );
                return;
            }
            if attempt == MISMATCHES_BEFORE_POWER_CYCLE {
                assert_eq!(code, STATUS_PIN_AUTH_BLOCKED);
                assert!(retries.power_cycle_required);
                assert_eq!(
                    status(&token(&mut device, PinProtocol::Two).unwrap_err()),
                    STATUS_PIN_AUTH_BLOCKED
                );
            } else {
                assert_eq!(code, STATUS_PIN_INVALID);
            }
        }
        device.transport_mut().emulator.power_cycle();
    }
}

#[test]
fn a_correct_pin_resets_the_counter() {
    let mut device = open(Config::default());
    pin::set_pin(&mut device, PinProtocol::Two, PIN, deadline()).unwrap();
    pin::pin_token(&mut device, PinProtocol::Two, b"000000", None, deadline()).unwrap_err();
    token(&mut device, PinProtocol::Two).unwrap();
    let retries = pin::pin_retries(&mut device, PinProtocol::Two, deadline()).unwrap();
    assert_eq!(retries.retries, MAXIMUM_PIN_RETRIES);
}

#[test]
fn hmac_secret_mc_matches_the_later_assertion() {
    let mut device = open(Config {
        hmac_secret_mc: true,
        ..Config::default()
    });
    let agreement = pin::key_agreement(&mut device, PinProtocol::Two, deadline()).unwrap();
    let request = MakeCredential {
        rp_id: RP_ID,
        user_name: "user@host",
        exclude: &[],
        cred_protect: Some(CRED_PROTECT_UV_OPTIONAL_WITH_LIST),
        verification: Verification::Presence,
        hmac_secret_mc: Some((&agreement, &SALT)),
    };
    let created =
        credential::make_credential(&mut device, &request, deadline(), &mut NoObserver).unwrap();
    let from_creation = created.hmac_secret_output.unwrap();
    let assertion = assert_with(
        &mut device,
        PinProtocol::Two,
        &created.credential_id,
        Verification::Presence,
        &SALT,
    )
    .unwrap();
    assert_eq!(Some(from_creation), assertion.hmac_secret_output);
    assert_eq!(device.transport_mut().emulator.touches, 2);
}

#[test]
fn excluded_credentials_and_policies_are_reported() {
    let mut device = open(Config::default());
    let created = enroll(
        &mut device,
        Verification::Presence,
        CRED_PROTECT_UV_OPTIONAL_WITH_LIST,
        &[],
    )
    .unwrap();
    let error = enroll(
        &mut device,
        Verification::Presence,
        CRED_PROTECT_UV_OPTIONAL_WITH_LIST,
        &[b"unknown", &created.credential_id],
    )
    .unwrap_err();
    assert_eq!(status(&error), STATUS_CREDENTIAL_EXCLUDED);
    assert!(error.to_string().contains("already uses this security key"));
    device.transport_mut().emulator.deny = true;
    let error = assert_with(
        &mut device,
        PinProtocol::Two,
        &created.credential_id,
        Verification::Presence,
        &SALT,
    )
    .unwrap_err();
    assert_eq!(status(&error), STATUS_OPERATION_DENIED);
    let error = assert_with(
        &mut device,
        PinProtocol::Two,
        b"unknown",
        Verification::Presence,
        &SALT,
    )
    .unwrap_err();
    assert_eq!(status(&error), STATUS_NO_CREDENTIALS);
}

#[test]
fn always_uv_requires_verification() {
    let mut device = open(Config {
        always_uv: true,
        ..Config::default()
    });
    let info = get_info(&mut device, deadline()).unwrap();
    assert_eq!(info.always_uv, OptionState::Enabled);
    let error = enroll(
        &mut device,
        Verification::Presence,
        CRED_PROTECT_UV_OPTIONAL_WITH_LIST,
        &[],
    )
    .unwrap_err();
    assert_eq!(status(&error), STATUS_PIN_REQUIRED);
}

#[test]
fn built_in_verification_is_used() {
    let mut device = open(Config {
        built_in_uv: true,
        ..Config::default()
    });
    let created = enroll(
        &mut device,
        Verification::BuiltIn,
        CRED_PROTECT_UV_REQUIRED,
        &[],
    )
    .unwrap();
    assert!(created.user_verified);
    let assertion = assert_with(
        &mut device,
        PinProtocol::Two,
        &created.credential_id,
        Verification::BuiltIn,
        &SALT,
    )
    .unwrap();
    assert!(assertion.user_verified());
    let permissions = Permissions {
        permissions: PERMISSION_GET_ASSERTION,
        rp_id: RP_ID,
    };
    let uv_token = pin::uv_token(&mut device, PinProtocol::Two, permissions, deadline()).unwrap();
    let with_token = assert_with(
        &mut device,
        PinProtocol::Two,
        &created.credential_id,
        Verification::Token(&uv_token),
        &SALT,
    )
    .unwrap();
    assert_eq!(assertion.hmac_secret_output, with_token.hmac_secret_output);
}

#[test]
fn a_token_for_another_relying_party_is_rejected() {
    let mut device = open(Config::default());
    pin::set_pin(&mut device, PinProtocol::Two, PIN, deadline()).unwrap();
    let permissions = Permissions {
        permissions: PERMISSION_MAKE_CREDENTIAL,
        rp_id: "example.com",
    };
    let other = pin::pin_token(
        &mut device,
        PinProtocol::Two,
        PIN,
        Some(permissions),
        deadline(),
    )
    .unwrap();
    let error = enroll(
        &mut device,
        Verification::Token(&other),
        CRED_PROTECT_UV_REQUIRED,
        &[],
    )
    .unwrap_err();
    assert!(matches!(error, CtapError::Status(_)), "{error:?}");
}

#[test]
fn authenticator_data_is_checked() {
    let mut data = rp_id_hash(RP_ID).to_vec();
    data.push(0x01);
    data.extend_from_slice(&5_u32.to_be_bytes());
    let parsed = parse_authenticator_data(&data, RP_ID).unwrap();
    assert!(parsed.user_present());
    assert!(!parsed.user_verified());
    assert_eq!(parsed.sign_count, 5);
    assert!(parse_authenticator_data(&data, "example.com").is_err());
    for length in 0..data.len() {
        assert!(parse_authenticator_data(&data[..length], RP_ID).is_err());
    }
    let mut trailing = data.clone();
    trailing.push(0);
    assert!(parse_authenticator_data(&trailing, RP_ID).is_err());
    let mut extensions_not_a_map = data.clone();
    extensions_not_a_map[32] |= 0x80;
    extensions_not_a_map.push(0x01);
    assert!(parse_authenticator_data(&extensions_not_a_map, RP_ID).is_err());
    let mut empty_credential = data;
    empty_credential[32] |= 0x40;
    empty_credential.extend_from_slice(&[0; 16]);
    empty_credential.extend_from_slice(&[0, 0]);
    empty_credential.push(0xa0);
    assert!(parse_authenticator_data(&empty_credential, RP_ID).is_err());
}

#[test]
fn signatures_use_the_given_hash_and_can_skip_the_touch() {
    let mut device = open(Config::default());
    let created = enroll(
        &mut device,
        Verification::Presence,
        CRED_PROTECT_UV_OPTIONAL_WITH_LIST,
        &[],
    )
    .unwrap();
    let key = created
        .public_key
        .get(&Value::integer(COSE_X))
        .and_then(Value::as_bytes)
        .unwrap();
    let key = VerifyingKey::from_bytes(key.try_into().unwrap()).unwrap();
    let hash = [9; CLIENT_DATA_HASH_LENGTH];
    let touches = device.transport_mut().emulator.touches;
    for user_presence in [true, false] {
        let request = GetAssertion {
            rp_id: RP_ID,
            credential_id: &created.credential_id,
            client_data_hash: Some(&hash),
            user_presence,
            verification: Verification::Presence,
            hmac_secret: None,
        };
        let assertion =
            credential::get_assertion(&mut device, &request, deadline(), &mut NoObserver).unwrap();
        assert_eq!(assertion.user_present(), user_presence);
        assert!(assertion.hmac_secret_output.is_none());
        let mut signed = assertion.authenticator_data.clone();
        signed.extend_from_slice(&hash);
        let signature = Signature::from_slice(&assertion.signature).unwrap();
        key.verify_strict(&signed, &signature).unwrap();
    }
    assert_eq!(device.transport_mut().emulator.touches, touches + 1);
}

#[test]
fn one_key_agreement_serves_the_token_and_the_hmac_secret() {
    for protocol in [PinProtocol::One, PinProtocol::Two] {
        let mut device = open(protocol_config(protocol));
        pin::set_pin(&mut device, protocol, PIN, deadline()).unwrap();
        let pin_token = token(&mut device, protocol).unwrap();
        let created = enroll(
            &mut device,
            Verification::Token(&pin_token),
            CRED_PROTECT_UV_REQUIRED,
            &[],
        )
        .unwrap();
        let id = created.credential_id;
        let expected = assert_with(
            &mut device,
            protocol,
            &id,
            Verification::Token(&pin_token),
            &SALT,
        )
        .unwrap();
        let agreement = pin::key_agreement(&mut device, protocol, deadline()).unwrap();
        let permissions = Permissions {
            permissions: PERMISSION_GET_ASSERTION,
            rp_id: RP_ID,
        };
        let shared_token =
            pin::pin_token_with(&mut device, &agreement, PIN, Some(permissions), deadline())
                .unwrap();
        let request = GetAssertion {
            rp_id: RP_ID,
            credential_id: &id,
            client_data_hash: None,
            user_presence: true,
            verification: Verification::Token(&shared_token),
            hmac_secret: Some((&agreement, &SALT)),
        };
        let assertion =
            credential::get_assertion(&mut device, &request, deadline(), &mut NoObserver).unwrap();
        assert!(assertion.user_verified());
        assert_eq!(assertion.hmac_secret_output, expected.hmac_secret_output);
    }
}

#[test]
fn a_key_without_pin_uv_auth_tokens_gets_a_plain_pin_token() {
    let protocol = PinProtocol::Two;
    let mut device = open(Config {
        pin_uv_auth_token: false,
        ..protocol_config(protocol)
    });
    pin::set_pin(&mut device, protocol, PIN, deadline()).unwrap();
    let info = get_info(&mut device, deadline()).unwrap();
    assert_eq!(info.pin_uv_auth_token, OptionState::Disabled);
    assert_eq!(
        super::select::verification_plan(&info, true),
        Ok(super::select::UvPlan::Pin(protocol))
    );
    assert_eq!(
        status(&token(&mut device, protocol).unwrap_err()),
        super::emulator::STATUS_INVALID_SUBCOMMAND
    );
    let agreement = pin::key_agreement(&mut device, protocol, deadline()).unwrap();
    let permissions = Permissions {
        permissions: PERMISSION_MAKE_CREDENTIAL | PERMISSION_GET_ASSERTION,
        rp_id: RP_ID,
    };
    let pin_token =
        pin::pin_token_for(&mut device, &info, &agreement, PIN, permissions, deadline()).unwrap();
    let created = enroll(
        &mut device,
        Verification::Token(&pin_token),
        CRED_PROTECT_UV_REQUIRED,
        &[],
    )
    .unwrap();
    let assertion = assert_with(
        &mut device,
        protocol,
        &created.credential_id,
        Verification::Token(&pin_token),
        &SALT,
    )
    .unwrap();
    assert!(assertion.user_verified());
}

#[test]
fn enrollment_uses_a_token_when_the_key_requires_one() {
    let protocol = PinProtocol::Two;
    let mut device = open(Config {
        make_credential_uv_not_required: false,
        ..protocol_config(protocol)
    });
    pin::set_pin(&mut device, protocol, PIN, deadline()).unwrap();
    let info = get_info(&mut device, deadline()).unwrap();
    assert_eq!(info.make_credential_uv_not_required, OptionState::Disabled);
    assert_eq!(
        super::select::verification_plan(&info, false),
        Ok(super::select::UvPlan::Presence)
    );
    assert_eq!(
        super::select::enrollment_plan(&info, false),
        Ok(super::select::UvPlan::Pin(protocol))
    );
    let error = enroll(
        &mut device,
        Verification::Presence,
        CRED_PROTECT_UV_OPTIONAL_WITH_LIST,
        &[],
    )
    .unwrap_err();
    assert_eq!(status(&error), STATUS_PIN_REQUIRED);
    let pin_token = token(&mut device, protocol).unwrap();
    let created = enroll(
        &mut device,
        Verification::Token(&pin_token),
        CRED_PROTECT_UV_OPTIONAL_WITH_LIST,
        &[],
    )
    .unwrap();
    assert_with(
        &mut device,
        protocol,
        &created.credential_id,
        Verification::Presence,
        &SALT,
    )
    .unwrap();
}

#[test]
fn a_pin_without_assertion_permissions_is_not_planned() {
    let mut device = open(protocol_config(PinProtocol::Two));
    pin::set_pin(&mut device, PinProtocol::Two, PIN, deadline()).unwrap();
    let mut info = get_info(&mut device, deadline()).unwrap();
    info.no_mc_ga_permissions_with_client_pin = OptionState::Enabled;
    assert_eq!(
        super::select::verification_plan(&info, true),
        Err(super::select::PlanError::PinNotPermitted)
    );
}

#[test]
fn always_uv_keys_are_enrolled_with_verification() {
    let protocol = PinProtocol::Two;
    let mut device = open(Config {
        always_uv: true,
        ..protocol_config(protocol)
    });
    let info = get_info(&mut device, deadline()).unwrap();
    assert!(super::select::enrollment_uv_required(&info, false));
    assert_eq!(
        super::select::enrollment_plan(&info, false),
        Err(super::select::PlanError::NoUserVerification)
    );
    pin::set_pin(&mut device, protocol, PIN, deadline()).unwrap();
    let info = get_info(&mut device, deadline()).unwrap();
    assert_eq!(
        super::select::enrollment_plan(&info, false),
        Ok(super::select::UvPlan::Pin(protocol))
    );
    assert_eq!(
        super::select::verification_plan(&info, true),
        Ok(super::select::UvPlan::Pin(protocol))
    );
}

#[test]
fn pin_protected_credentials_are_excluded_only_with_verification() {
    let mut device = open(Config::default());
    pin::set_pin(&mut device, PinProtocol::Two, PIN, deadline()).unwrap();
    let pin_token = token(&mut device, PinProtocol::Two).unwrap();
    let protected = enroll(
        &mut device,
        Verification::Token(&pin_token),
        CRED_PROTECT_UV_REQUIRED,
        &[],
    )
    .unwrap();
    enroll(
        &mut device,
        Verification::Presence,
        CRED_PROTECT_UV_OPTIONAL_WITH_LIST,
        &[&protected.credential_id],
    )
    .unwrap();
    let again = token(&mut device, PinProtocol::Two).unwrap();
    let error = enroll(
        &mut device,
        Verification::Token(&again),
        CRED_PROTECT_UV_OPTIONAL_WITH_LIST,
        &[&protected.credential_id],
    )
    .unwrap_err();
    assert_eq!(status(&error), STATUS_CREDENTIAL_EXCLUDED);
}

#[test]
fn an_exclude_list_above_the_limit_is_refused() {
    let limit = usize::try_from(Config::default().maximum_credentials_in_list).unwrap();
    let mut device = open(Config::default());
    let at_limit: Vec<&[u8]> = vec![b"unknown"; limit];
    enroll(
        &mut device,
        Verification::Presence,
        CRED_PROTECT_UV_OPTIONAL_WITH_LIST,
        &at_limit,
    )
    .unwrap();
    let above_limit: Vec<&[u8]> = vec![b"unknown"; limit + 1];
    let error = enroll(
        &mut device,
        Verification::Presence,
        CRED_PROTECT_UV_OPTIONAL_WITH_LIST,
        &above_limit,
    )
    .unwrap_err();
    assert_eq!(status(&error), STATUS_LIMIT_EXCEEDED);
}
