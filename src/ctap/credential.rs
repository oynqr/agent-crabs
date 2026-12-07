use std::time::Instant;

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::cbor::{self, Value};
use super::device::{CtapError, Device, Observer, Transport};
use super::info::{
    AAGUID_LENGTH, EXTENSION_CRED_PROTECT, EXTENSION_HMAC_SECRET, EXTENSION_HMAC_SECRET_MC,
};
use super::pin::{self, KeyAgreement, PinProtocol, PinToken};

pub(crate) const COMMAND_MAKE_CREDENTIAL: u8 = 0x01;
pub(crate) const COMMAND_GET_ASSERTION: u8 = 0x02;
pub(crate) const RP_ID_HASH_LENGTH: usize = 32;
pub const CLIENT_DATA_HASH_LENGTH: usize = 32;
pub const HMAC_SECRET_LENGTH: usize = 32;
pub(crate) const USER_ID_LENGTH: usize = 32;

pub(crate) const FLAG_USER_PRESENT: u8 = 0x01;
pub(crate) const FLAG_USER_VERIFIED: u8 = 0x04;
pub(crate) const FLAG_ATTESTED_CREDENTIAL: u8 = 0x40;
pub(crate) const FLAG_EXTENSIONS: u8 = 0x80;

#[cfg(any(test, feature = "soft-authenticator"))]
pub(crate) const CRED_PROTECT_UV_OPTIONAL: u64 = 1;
pub const CRED_PROTECT_UV_OPTIONAL_WITH_LIST: u64 = 2;
pub(crate) const CRED_PROTECT_UV_REQUIRED: u64 = 3;

pub(crate) const ALGORITHM_EDDSA: i64 = -8;
pub(crate) const ALGORITHM_ES256: i64 = -7;
pub(crate) const CREDENTIAL_TYPE: &str = "public-key";
const SIGN_COUNT_LENGTH: usize = 4;
const CREDENTIAL_ID_LENGTH_LENGTH: usize = 2;

pub(crate) const MAKE_CREDENTIAL_CLIENT_DATA_HASH: u64 = 0x01;
pub(crate) const MAKE_CREDENTIAL_RP: u64 = 0x02;
pub(crate) const MAKE_CREDENTIAL_USER: u64 = 0x03;
pub(crate) const MAKE_CREDENTIAL_PARAMETERS: u64 = 0x04;
pub(crate) const MAKE_CREDENTIAL_EXCLUDE_LIST: u64 = 0x05;
pub(crate) const MAKE_CREDENTIAL_EXTENSIONS: u64 = 0x06;
pub(crate) const MAKE_CREDENTIAL_OPTIONS: u64 = 0x07;
pub(crate) const MAKE_CREDENTIAL_AUTH_PARAM: u64 = 0x08;
pub(crate) const MAKE_CREDENTIAL_PROTOCOL: u64 = 0x09;
#[cfg(any(test, feature = "soft-authenticator"))]
pub(crate) const MAKE_CREDENTIAL_RESPONSE_FORMAT: u64 = 0x01;
pub(crate) const MAKE_CREDENTIAL_RESPONSE_AUTH_DATA: u64 = 0x02;
#[cfg(any(test, feature = "soft-authenticator"))]
pub(crate) const MAKE_CREDENTIAL_RESPONSE_ATTESTATION: u64 = 0x03;

pub(crate) const GET_ASSERTION_RP_ID: u64 = 0x01;
pub(crate) const GET_ASSERTION_CLIENT_DATA_HASH: u64 = 0x02;
pub(crate) const GET_ASSERTION_ALLOW_LIST: u64 = 0x03;
pub(crate) const GET_ASSERTION_EXTENSIONS: u64 = 0x04;
pub(crate) const GET_ASSERTION_OPTIONS: u64 = 0x05;
pub(crate) const GET_ASSERTION_AUTH_PARAM: u64 = 0x06;
pub(crate) const GET_ASSERTION_PROTOCOL: u64 = 0x07;
pub(crate) const GET_ASSERTION_RESPONSE_CREDENTIAL: u64 = 0x01;
pub(crate) const GET_ASSERTION_RESPONSE_AUTH_DATA: u64 = 0x02;
pub(crate) const GET_ASSERTION_RESPONSE_SIGNATURE: u64 = 0x03;

pub(crate) const HMAC_SECRET_KEY_AGREEMENT: u64 = 0x01;
pub(crate) const HMAC_SECRET_SALT_ENCRYPTED: u64 = 0x02;
pub(crate) const HMAC_SECRET_SALT_AUTH: u64 = 0x03;
pub(crate) const HMAC_SECRET_PROTOCOL: u64 = 0x04;

pub(crate) const OPTION_UP: &str = "up";
pub(crate) const OPTION_UV: &str = "uv";

#[derive(Debug, Clone, Copy)]
pub enum Verification<'a> {
    Presence,
    Token(&'a PinToken),
    BuiltIn,
}

impl Verification<'_> {
    pub(crate) const fn verifies_user(self) -> bool {
        !matches!(self, Self::Presence)
    }

    fn authenticate(
        self,
        client_data_hash: &[u8; CLIENT_DATA_HASH_LENGTH],
        auth_param_key: u64,
        protocol_key: u64,
        parameters: &mut Vec<(Value, Value)>,
    ) {
        if let Self::Token(token) = self {
            parameters.push((
                Value::Unsigned(auth_param_key),
                Value::Bytes(token.authenticate(client_data_hash)),
            ));
            parameters.push((
                Value::Unsigned(protocol_key),
                Value::Unsigned(token.protocol().number()),
            ));
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AttestedCredential {
    pub aaguid: [u8; AAGUID_LENGTH],
    pub credential_id: Vec<u8>,
    pub public_key: Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AuthenticatorData {
    pub flags: u8,
    pub(crate) sign_count: u32,
    pub(crate) attested_credential: Option<AttestedCredential>,
    pub(crate) extensions: Option<Value>,
}

impl AuthenticatorData {
    pub const fn user_present(&self) -> bool {
        self.flags & FLAG_USER_PRESENT != 0
    }

    pub const fn user_verified(&self) -> bool {
        self.flags & FLAG_USER_VERIFIED != 0
    }

    fn extension(&self, name: &str) -> Option<&Value> {
        self.extensions.as_ref()?.get_text_key(name)
    }
}

pub(crate) fn rp_id_hash(rp_id: &str) -> [u8; RP_ID_HASH_LENGTH] {
    Sha256::digest(rp_id.as_bytes()).into()
}

fn take<'a>(bytes: &mut &'a [u8], length: usize) -> Result<&'a [u8], CtapError> {
    const SHORT: CtapError = CtapError::Protocol("the authenticator data is too short");
    let (head, tail) = bytes.split_at_checked(length).ok_or(SHORT)?;
    *bytes = tail;
    Ok(head)
}

fn take_cbor(bytes: &mut &[u8]) -> Result<Value, CtapError> {
    let (value, length) = cbor::decode_prefix(bytes)?;
    *bytes = &bytes[length..];
    Ok(value)
}

pub(crate) fn parse_authenticator_data(
    mut bytes: &[u8],
    rp_id: &str,
) -> Result<AuthenticatorData, CtapError> {
    if take(&mut bytes, RP_ID_HASH_LENGTH)? != rp_id_hash(rp_id) {
        return Err(CtapError::Protocol(
            "the authenticator data is for another relying party",
        ));
    }
    let flags = take(&mut bytes, 1)?[0];
    let sign_count = u32::from_be_bytes(
        take(&mut bytes, SIGN_COUNT_LENGTH)?
            .try_into()
            .expect("the sign count has four bytes"),
    );
    let attested_credential = if flags & FLAG_ATTESTED_CREDENTIAL == 0 {
        None
    } else {
        let aaguid = take(&mut bytes, AAGUID_LENGTH)?
            .try_into()
            .expect("the AAGUID has sixteen bytes");
        let length = u16::from_be_bytes(
            take(&mut bytes, CREDENTIAL_ID_LENGTH_LENGTH)?
                .try_into()
                .expect("the length has two bytes"),
        );
        let credential_id = take(&mut bytes, usize::from(length))?.to_vec();
        if credential_id.is_empty() {
            return Err(CtapError::Protocol("the credential ID is empty"));
        }
        let public_key = take_cbor(&mut bytes)?;
        Some(AttestedCredential {
            aaguid,
            credential_id,
            public_key,
        })
    };
    let extensions = if flags & FLAG_EXTENSIONS == 0 {
        None
    } else {
        let extensions = take_cbor(&mut bytes)?;
        if extensions.as_map().is_none() {
            return Err(CtapError::Protocol("the extensions aren't a map"));
        }
        Some(extensions)
    };
    if !bytes.is_empty() {
        return Err(CtapError::Protocol(
            "the authenticator data has bytes after the end",
        ));
    }
    Ok(AuthenticatorData {
        flags,
        sign_count,
        attested_credential,
        extensions,
    })
}

fn random_bytes<const N: usize>() -> Result<[u8; N], CtapError> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(pin::randomness_error)?;
    Ok(bytes)
}

fn hmac_secret_input(
    agreement: &KeyAgreement,
    salt: &[u8; HMAC_SECRET_LENGTH],
) -> Result<Value, CtapError> {
    let salt_encrypted = agreement.shared_secret.encrypt(salt)?;
    let salt_auth = agreement.shared_secret.authenticate(&salt_encrypted);
    let mut input = vec![
        (
            Value::Unsigned(HMAC_SECRET_KEY_AGREEMENT),
            agreement.platform_key.clone(),
        ),
        (
            Value::Unsigned(HMAC_SECRET_SALT_ENCRYPTED),
            Value::Bytes(salt_encrypted),
        ),
        (
            Value::Unsigned(HMAC_SECRET_SALT_AUTH),
            Value::Bytes(salt_auth),
        ),
    ];
    if agreement.shared_secret.protocol() != PinProtocol::One {
        input.push((
            Value::Unsigned(HMAC_SECRET_PROTOCOL),
            Value::Unsigned(agreement.shared_secret.protocol().number()),
        ));
    }
    Ok(Value::Map(input))
}

fn hmac_secret_output(
    agreement: &KeyAgreement,
    encrypted: Option<&Value>,
) -> Result<Zeroizing<[u8; HMAC_SECRET_LENGTH]>, CtapError> {
    let encrypted = encrypted
        .and_then(Value::as_bytes)
        .ok_or(CtapError::Protocol(
            "the response has no hmac-secret output",
        ))?;
    let decrypted = agreement.shared_secret.decrypt(encrypted)?;
    let mut output = Zeroizing::new([0; HMAC_SECRET_LENGTH]);
    if decrypted.len() != HMAC_SECRET_LENGTH {
        return Err(CtapError::Protocol(
            "the hmac-secret output has a wrong length",
        ));
    }
    output.copy_from_slice(&decrypted);
    Ok(output)
}

pub(crate) fn credential_descriptor(credential_id: &[u8]) -> Value {
    Value::Map(vec![
        (Value::text("id"), Value::Bytes(credential_id.to_vec())),
        (Value::text("type"), Value::text(CREDENTIAL_TYPE)),
    ])
}

fn options(verification: Verification<'_>, user_presence: bool) -> Option<Value> {
    let mut entries = Vec::new();
    if !user_presence {
        entries.push((Value::text(OPTION_UP), Value::Bool(false)));
    }
    if matches!(verification, Verification::BuiltIn) {
        entries.push((Value::text(OPTION_UV), Value::Bool(true)));
    }
    (!entries.is_empty()).then_some(Value::Map(entries))
}

fn check_verification(
    data: &AuthenticatorData,
    verification: Verification<'_>,
    user_presence: bool,
) -> Result<(), CtapError> {
    if user_presence && !data.user_present() {
        return Err(CtapError::Protocol("the security key wasn't touched"));
    }
    if verification.verifies_user() && !data.user_verified() {
        return Err(CtapError::Protocol(
            "the security key didn't verify the user",
        ));
    }
    Ok(())
}

#[derive(Debug)]
pub struct MakeCredential<'a> {
    pub rp_id: &'a str,
    pub user_name: &'a str,
    pub exclude: &'a [&'a [u8]],
    pub cred_protect: Option<u64>,
    pub verification: Verification<'a>,
    pub hmac_secret_mc: Option<(&'a KeyAgreement, &'a [u8; HMAC_SECRET_LENGTH])>,
}

#[derive(Debug)]
pub struct NewCredential {
    pub credential_id: Vec<u8>,
    pub aaguid: [u8; AAGUID_LENGTH],
    pub user_verified: bool,
    pub cred_protect: Option<u64>,
    pub public_key: Value,
    pub hmac_secret_output: Option<Zeroizing<[u8; HMAC_SECRET_LENGTH]>>,
}

fn make_credential_extensions(request: &MakeCredential<'_>) -> Result<Value, CtapError> {
    let mut extensions = vec![(Value::text(EXTENSION_HMAC_SECRET), Value::Bool(true))];
    if let Some(level) = request.cred_protect {
        extensions.push((Value::text(EXTENSION_CRED_PROTECT), Value::Unsigned(level)));
    }
    if let Some((agreement, salt)) = request.hmac_secret_mc {
        extensions.push((
            Value::text(EXTENSION_HMAC_SECRET_MC),
            hmac_secret_input(agreement, salt)?,
        ));
    }
    Ok(Value::Map(extensions))
}

fn make_credential_parameters(
    request: &MakeCredential<'_>,
    client_data_hash: &[u8; CLIENT_DATA_HASH_LENGTH],
) -> Result<Vec<(Value, Value)>, CtapError> {
    let user_id = random_bytes::<USER_ID_LENGTH>()?;
    let mut parameters = vec![
        (
            Value::Unsigned(MAKE_CREDENTIAL_CLIENT_DATA_HASH),
            Value::Bytes(client_data_hash.to_vec()),
        ),
        (
            Value::Unsigned(MAKE_CREDENTIAL_RP),
            Value::Map(vec![
                (Value::text("id"), Value::text(request.rp_id)),
                (Value::text("name"), Value::text(request.rp_id)),
            ]),
        ),
        (
            Value::Unsigned(MAKE_CREDENTIAL_USER),
            Value::Map(vec![
                (Value::text("id"), Value::Bytes(user_id.to_vec())),
                (Value::text("name"), Value::text(request.user_name)),
                (Value::text("displayName"), Value::text(request.user_name)),
            ]),
        ),
        (
            Value::Unsigned(MAKE_CREDENTIAL_PARAMETERS),
            Value::Array(
                [ALGORITHM_EDDSA, ALGORITHM_ES256]
                    .into_iter()
                    .map(|algorithm| {
                        Value::Map(vec![
                            (Value::text("alg"), Value::integer(algorithm)),
                            (Value::text("type"), Value::text(CREDENTIAL_TYPE)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            Value::Unsigned(MAKE_CREDENTIAL_EXTENSIONS),
            make_credential_extensions(request)?,
        ),
    ];
    if !request.exclude.is_empty() {
        parameters.push((
            Value::Unsigned(MAKE_CREDENTIAL_EXCLUDE_LIST),
            Value::Array(
                request
                    .exclude
                    .iter()
                    .map(|id| credential_descriptor(id))
                    .collect(),
            ),
        ));
    }
    if let Some(options) = options(request.verification, true) {
        parameters.push((Value::Unsigned(MAKE_CREDENTIAL_OPTIONS), options));
    }
    request.verification.authenticate(
        client_data_hash,
        MAKE_CREDENTIAL_AUTH_PARAM,
        MAKE_CREDENTIAL_PROTOCOL,
        &mut parameters,
    );
    Ok(parameters)
}

pub fn make_credential<T: Transport>(
    device: &mut Device<T>,
    request: &MakeCredential<'_>,
    deadline: Instant,
    observer: &mut dyn Observer,
) -> Result<NewCredential, CtapError> {
    let client_data_hash = random_bytes::<CLIENT_DATA_HASH_LENGTH>()?;
    let parameters = make_credential_parameters(request, &client_data_hash)?;
    let response = device
        .cbor(
            COMMAND_MAKE_CREDENTIAL,
            Some(&Value::Map(parameters)),
            deadline,
            observer,
        )?
        .ok_or(CtapError::Protocol("makeCredential returned no data"))?;
    let auth_data = response
        .get_unsigned_key(MAKE_CREDENTIAL_RESPONSE_AUTH_DATA)
        .and_then(Value::as_bytes)
        .ok_or(CtapError::Protocol(
            "makeCredential returned no authenticator data",
        ))?;
    let data = parse_authenticator_data(auth_data, request.rp_id)?;
    check_verification(&data, request.verification, true)?;
    if data.extension(EXTENSION_HMAC_SECRET) != Some(&Value::Bool(true)) {
        return Err(CtapError::Protocol(
            "the security key didn't enable hmac-secret",
        ));
    }
    let cred_protect = data
        .extension(EXTENSION_CRED_PROTECT)
        .and_then(Value::as_unsigned);
    if request.cred_protect.is_some() && cred_protect != request.cred_protect {
        return Err(CtapError::Protocol(
            "the security key didn't apply the credential protection",
        ));
    }
    let hmac_secret_output = request
        .hmac_secret_mc
        .map(|(agreement, _)| {
            hmac_secret_output(agreement, data.extension(EXTENSION_HMAC_SECRET_MC))
        })
        .transpose()?;
    let user_verified = data.user_verified();
    let attested = data
        .attested_credential
        .ok_or(CtapError::Protocol("makeCredential returned no credential"))?;
    Ok(NewCredential {
        credential_id: attested.credential_id,
        aaguid: attested.aaguid,
        public_key: attested.public_key,
        user_verified,
        cred_protect,
        hmac_secret_output,
    })
}

#[derive(Debug, Clone, Copy)]
pub struct GetAssertion<'a> {
    pub rp_id: &'a str,
    pub credential_id: &'a [u8],
    pub client_data_hash: Option<&'a [u8; CLIENT_DATA_HASH_LENGTH]>,
    pub user_presence: bool,
    pub verification: Verification<'a>,
    pub hmac_secret: Option<(&'a KeyAgreement, &'a [u8; HMAC_SECRET_LENGTH])>,
}

#[derive(Debug)]
pub struct Assertion {
    pub flags: u8,
    pub(crate) sign_count: u32,
    pub authenticator_data: Vec<u8>,
    pub signature: Vec<u8>,
    pub hmac_secret_output: Option<Zeroizing<[u8; HMAC_SECRET_LENGTH]>>,
}

impl Assertion {
    pub const fn user_present(&self) -> bool {
        self.flags & FLAG_USER_PRESENT != 0
    }

    pub const fn user_verified(&self) -> bool {
        self.flags & FLAG_USER_VERIFIED != 0
    }
}

fn get_assertion_parameters(
    request: &GetAssertion<'_>,
    client_data_hash: &[u8; CLIENT_DATA_HASH_LENGTH],
) -> Result<Vec<(Value, Value)>, CtapError> {
    let mut parameters = vec![
        (
            Value::Unsigned(GET_ASSERTION_RP_ID),
            Value::text(request.rp_id),
        ),
        (
            Value::Unsigned(GET_ASSERTION_CLIENT_DATA_HASH),
            Value::Bytes(client_data_hash.to_vec()),
        ),
        (
            Value::Unsigned(GET_ASSERTION_ALLOW_LIST),
            Value::Array(vec![credential_descriptor(request.credential_id)]),
        ),
    ];
    if let Some((agreement, salt)) = request.hmac_secret {
        parameters.push((
            Value::Unsigned(GET_ASSERTION_EXTENSIONS),
            Value::Map(vec![(
                Value::text(EXTENSION_HMAC_SECRET),
                hmac_secret_input(agreement, salt)?,
            )]),
        ));
    }
    if let Some(options) = options(request.verification, request.user_presence) {
        parameters.push((Value::Unsigned(GET_ASSERTION_OPTIONS), options));
    }
    request.verification.authenticate(
        client_data_hash,
        GET_ASSERTION_AUTH_PARAM,
        GET_ASSERTION_PROTOCOL,
        &mut parameters,
    );
    Ok(parameters)
}

pub fn get_assertion<T: Transport>(
    device: &mut Device<T>,
    request: &GetAssertion<'_>,
    deadline: Instant,
    observer: &mut dyn Observer,
) -> Result<Assertion, CtapError> {
    let client_data_hash = match request.client_data_hash {
        Some(hash) => *hash,
        None => random_bytes::<CLIENT_DATA_HASH_LENGTH>()?,
    };
    let parameters = get_assertion_parameters(request, &client_data_hash)?;
    let response = device
        .cbor(
            COMMAND_GET_ASSERTION,
            Some(&Value::Map(parameters)),
            deadline,
            observer,
        )?
        .ok_or(CtapError::Protocol("getAssertion returned no data"))?;
    if let Some(credential) = response.get_unsigned_key(GET_ASSERTION_RESPONSE_CREDENTIAL) {
        let id = credential.get_text_key("id").and_then(Value::as_bytes);
        if id != Some(request.credential_id) {
            return Err(CtapError::Protocol(
                "getAssertion returned another credential",
            ));
        }
    }
    let authenticator_data = response
        .get_unsigned_key(GET_ASSERTION_RESPONSE_AUTH_DATA)
        .and_then(Value::as_bytes)
        .ok_or(CtapError::Protocol(
            "getAssertion returned no authenticator data",
        ))?;
    let signature = response
        .get_unsigned_key(GET_ASSERTION_RESPONSE_SIGNATURE)
        .and_then(Value::as_bytes)
        .ok_or(CtapError::Protocol("getAssertion returned no signature"))?;
    let data = parse_authenticator_data(authenticator_data, request.rp_id)?;
    check_verification(&data, request.verification, request.user_presence)?;
    let hmac_secret_output = request
        .hmac_secret
        .map(|(agreement, _)| hmac_secret_output(agreement, data.extension(EXTENSION_HMAC_SECRET)))
        .transpose()?;
    Ok(Assertion {
        flags: data.flags,
        sign_count: data.sign_count,
        authenticator_data: authenticator_data.to_vec(),
        signature: signature.to_vec(),
        hmac_secret_output,
    })
}
