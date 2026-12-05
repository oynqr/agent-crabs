use ed25519_dalek::{Signer, SigningKey};
use hmac::{Hmac, KeyInit, Mac};
use p256::ecdh::EphemeralSecret;
use sha2::Sha256;
use zeroize::Zeroizing;

use super::cbor::{self, Value};
use super::credential::{
    ALGORITHM_EDDSA, ALGORITHM_ES256, COMMAND_GET_ASSERTION, COMMAND_MAKE_CREDENTIAL,
    CRED_PROTECT_UV_OPTIONAL, CRED_PROTECT_UV_REQUIRED, CREDENTIAL_TYPE, FLAG_ATTESTED_CREDENTIAL,
    FLAG_EXTENSIONS, FLAG_USER_PRESENT, FLAG_USER_VERIFIED, GET_ASSERTION_ALLOW_LIST,
    GET_ASSERTION_AUTH_PARAM, GET_ASSERTION_CLIENT_DATA_HASH, GET_ASSERTION_EXTENSIONS,
    GET_ASSERTION_OPTIONS, GET_ASSERTION_PROTOCOL, GET_ASSERTION_RESPONSE_AUTH_DATA,
    GET_ASSERTION_RESPONSE_CREDENTIAL, GET_ASSERTION_RESPONSE_SIGNATURE, GET_ASSERTION_RP_ID,
    HMAC_SECRET_KEY_AGREEMENT, HMAC_SECRET_LENGTH, HMAC_SECRET_PROTOCOL, HMAC_SECRET_SALT_AUTH,
    HMAC_SECRET_SALT_ENCRYPTED, MAKE_CREDENTIAL_AUTH_PARAM, MAKE_CREDENTIAL_CLIENT_DATA_HASH,
    MAKE_CREDENTIAL_EXCLUDE_LIST, MAKE_CREDENTIAL_EXTENSIONS, MAKE_CREDENTIAL_OPTIONS,
    MAKE_CREDENTIAL_PARAMETERS, MAKE_CREDENTIAL_PROTOCOL, MAKE_CREDENTIAL_RESPONSE_ATTESTATION,
    MAKE_CREDENTIAL_RESPONSE_AUTH_DATA, MAKE_CREDENTIAL_RESPONSE_FORMAT, MAKE_CREDENTIAL_RP,
    MAKE_CREDENTIAL_USER, OPTION_UP, OPTION_UV, rp_id_hash,
};
use super::device::{
    STATUS_CREDENTIAL_EXCLUDED, STATUS_NO_CREDENTIALS, STATUS_OPERATION_DENIED,
    STATUS_PIN_AUTH_BLOCKED, STATUS_PIN_AUTH_INVALID, STATUS_PIN_BLOCKED, STATUS_PIN_INVALID,
    STATUS_PIN_NOT_SET, STATUS_PIN_POLICY_VIOLATION, STATUS_PIN_REQUIRED, STATUS_SUCCESS,
    STATUS_UNSUPPORTED_ALGORITHM, STATUS_UNSUPPORTED_OPTION,
};
use super::info::{
    AAGUID_LENGTH, COMMAND_GET_INFO, EXTENSION_CRED_PROTECT, EXTENSION_HMAC_SECRET,
    EXTENSION_HMAC_SECRET_MC, KEY_AAGUID, KEY_EXTENSIONS, KEY_MAXIMUM_CREDENTIAL_COUNT,
    KEY_MAXIMUM_MESSAGE_SIZE, KEY_OPTIONS, KEY_PIN_PROTOCOLS, KEY_VERSIONS,
};
use super::pin::{
    self, COMMAND_CLIENT_PIN, COSE_ALGORITHM, COSE_CURVE, COSE_KEY_TYPE, COSE_X, PADDED_PIN_LENGTH,
    PARAMETER_AUTH_PARAM, PARAMETER_KEY_AGREEMENT, PARAMETER_NEW_PIN, PARAMETER_PERMISSIONS,
    PARAMETER_PIN_HASH, PARAMETER_PROTOCOL, PARAMETER_RP_ID, PARAMETER_SUBCOMMAND,
    PERMISSION_GET_ASSERTION, PERMISSION_MAKE_CREDENTIAL, PIN_HASH_LENGTH, PinProtocol,
    RESPONSE_KEY_AGREEMENT, RESPONSE_PIN_RETRIES, RESPONSE_POWER_CYCLE, RESPONSE_TOKEN,
    RESPONSE_UV_RETRIES, SUBCOMMAND_GET_KEY_AGREEMENT, SUBCOMMAND_GET_PIN_RETRIES,
    SUBCOMMAND_GET_PIN_TOKEN, SUBCOMMAND_GET_PIN_TOKEN_WITH_PERMISSIONS, SUBCOMMAND_GET_UV_RETRIES,
    SUBCOMMAND_GET_UV_TOKEN, SUBCOMMAND_SET_PIN, SharedSecret,
};

pub const SOFT_AAGUID: [u8; AAGUID_LENGTH] = *b"agent-crabs-soft";
pub const MAXIMUM_PIN_RETRIES: u64 = 8;
pub const MISMATCHES_BEFORE_POWER_CYCLE: u64 = 3;
pub const STATUS_INVALID_COMMAND: u8 = 0x01;
pub const STATUS_INVALID_PARAMETER: u8 = 0x02;
pub const STATUS_INVALID_CBOR: u8 = 0x12;
pub const STATUS_MISSING_PARAMETER: u8 = 0x14;
pub const STATUS_INVALID_OPTION: u8 = 0x2c;
pub const STATUS_NOT_ALLOWED: u8 = 0x30;
pub const STATUS_INVALID_SUBCOMMAND: u8 = 0x3e;
pub const COMMAND_SELECTION: u8 = 0x0b;
pub const STATUS_LIMIT_EXCEEDED: u8 = 0x15;

const NONCE_LENGTH: usize = 16;
const TAG_LENGTH: usize = 16;
const CREDENTIAL_ID_LENGTH: usize = NONCE_LENGTH + 1 + TAG_LENGTH;
const TOKEN_LENGTH: usize = 32;
const MAXIMUM_MESSAGE_SIZE: u64 = 1200;
const COSE_KEY_TYPE_OKP: i64 = 1;
const COSE_CURVE_ED25519: i64 = 6;
const OPTION_RK: &str = "rk";
const ATTESTATION_FORMAT_NONE: &str = "none";
const ID_CONTEXT: &[u8] = b"id";
const SIGNING_CONTEXT: &[u8] = b"signing";
const WITH_UV_CONTEXT: &[u8] = b"with uv";
const WITHOUT_UV_CONTEXT: &[u8] = b"without uv";

type Reply = Result<Option<Value>, u8>;

#[expect(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub pin_protocols: Vec<u64>,
    pub built_in_uv: bool,
    pub always_uv: bool,
    pub make_credential_uv_not_required: bool,
    pub pin_uv_auth_token: bool,
    pub hmac_secret_mc: bool,
    pub selection: bool,
    pub maximum_credentials_in_list: u64,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            pin_protocols: vec![2],
            built_in_uv: false,
            always_uv: false,
            make_credential_uv_not_required: true,
            pin_uv_auth_token: true,
            hmac_secret_mc: false,
            selection: true,
            maximum_credentials_in_list: 4,
        }
    }
}

struct Token {
    value: Zeroizing<[u8; TOKEN_LENGTH]>,
    protocol: PinProtocol,
    permissions: u64,
    rp_id: Option<String>,
}

pub struct Emulator {
    pub config: Config,
    pub deny: bool,
    pub touches: usize,
    master: Zeroizing<[u8; 32]>,
    key_agreement: EphemeralSecret,
    pin_hash: Option<[u8; PIN_HASH_LENGTH]>,
    pin_retries: u64,
    mismatches: u64,
    token: Option<Token>,
}

impl std::fmt::Debug for Emulator {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Emulator")
            .field("config", &self.config)
            .field("pin_set", &self.pin_hash.is_some())
            .field("pin_retries", &self.pin_retries)
            .finish_non_exhaustive()
    }
}

fn mac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC accepts keys of any length");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).expect("the system supplies random data");
    bytes
}

fn new_key_agreement() -> EphemeralSecret {
    pin::new_key_agreement_secret().expect("the system supplies random data")
}

fn parameter(parameters: &Value, key: u64) -> Option<&Value> {
    parameters.get_unsigned_key(key)
}

fn required(parameters: &Value, key: u64) -> Result<&Value, u8> {
    parameter(parameters, key).ok_or(STATUS_MISSING_PARAMETER)
}

fn required_bytes(parameters: &Value, key: u64) -> Result<&[u8], u8> {
    required(parameters, key)?
        .as_bytes()
        .ok_or(STATUS_INVALID_PARAMETER)
}

fn option(parameters: &Value, key: u64, name: &str) -> Result<Option<bool>, u8> {
    parameter(parameters, key)
        .and_then(|options| options.get_text_key(name))
        .map(|value| value.as_bool().ok_or(STATUS_INVALID_PARAMETER))
        .transpose()
}

impl Default for Emulator {
    fn default() -> Self {
        Self::new(Config::default())
    }
}

impl Emulator {
    pub fn new(config: Config) -> Self {
        Self {
            config,
            deny: false,
            touches: 0,
            master: Zeroizing::new(random()),
            key_agreement: new_key_agreement(),
            pin_hash: None,
            pin_retries: MAXIMUM_PIN_RETRIES,
            mismatches: 0,
            token: None,
        }
    }

    pub const fn pin_retries(&self) -> u64 {
        self.pin_retries
    }

    pub fn power_cycle(&mut self) {
        self.mismatches = 0;
        self.token = None;
        self.key_agreement = new_key_agreement();
    }

    pub fn info(&self) -> Value {
        let texts =
            |items: &[&str]| Value::Array(items.iter().map(|item| Value::text(item)).collect());
        let mut extensions = vec![EXTENSION_CRED_PROTECT, EXTENSION_HMAC_SECRET];
        if self.config.hmac_secret_mc {
            extensions.push(EXTENSION_HMAC_SECRET_MC);
        }
        let mut options = vec![
            (Value::text("rk"), Value::Bool(false)),
            (Value::text("up"), Value::Bool(true)),
            (
                Value::text("clientPin"),
                Value::Bool(self.pin_hash.is_some()),
            ),
            (
                Value::text("pinUvAuthToken"),
                Value::Bool(self.config.pin_uv_auth_token),
            ),
            (
                Value::text("makeCredUvNotRqd"),
                Value::Bool(self.config.make_credential_uv_not_required),
            ),
        ];
        if self.config.built_in_uv {
            options.push((Value::text("uv"), Value::Bool(true)));
        }
        if self.config.always_uv {
            options.push((Value::text("alwaysUv"), Value::Bool(true)));
        }
        let versions: &[&str] = if self.config.selection {
            &["FIDO_2_0", "FIDO_2_1"]
        } else {
            &["FIDO_2_0"]
        };
        Value::Map(vec![
            (Value::Unsigned(KEY_VERSIONS), texts(versions)),
            (Value::Unsigned(KEY_EXTENSIONS), texts(&extensions)),
            (
                Value::Unsigned(KEY_AAGUID),
                Value::Bytes(SOFT_AAGUID.to_vec()),
            ),
            (Value::Unsigned(KEY_OPTIONS), Value::Map(options)),
            (
                Value::Unsigned(KEY_MAXIMUM_MESSAGE_SIZE),
                Value::Unsigned(MAXIMUM_MESSAGE_SIZE),
            ),
            (
                Value::Unsigned(KEY_MAXIMUM_CREDENTIAL_COUNT),
                Value::Unsigned(self.config.maximum_credentials_in_list),
            ),
            (
                Value::Unsigned(KEY_PIN_PROTOCOLS),
                Value::Array(
                    self.config
                        .pin_protocols
                        .iter()
                        .map(|number| Value::Unsigned(*number))
                        .collect(),
                ),
            ),
        ])
    }

    pub fn handle(&mut self, command: u8, parameters: &[u8]) -> (u8, Option<Value>) {
        let parameters = if parameters.is_empty() {
            Value::Map(Vec::new())
        } else {
            match cbor::decode(parameters) {
                Ok(value) if value.as_map().is_some() => value,
                _ => return (STATUS_INVALID_CBOR, None),
            }
        };
        let reply = match command {
            COMMAND_GET_INFO => Ok(Some(self.info())),
            COMMAND_CLIENT_PIN => self.client_pin(&parameters),
            COMMAND_MAKE_CREDENTIAL => self.make_credential(&parameters),
            COMMAND_GET_ASSERTION => self.get_assertion(&parameters),
            COMMAND_SELECTION if self.config.selection => self.touch().map(|()| None),
            _ => Err(STATUS_INVALID_COMMAND),
        };
        match reply {
            Ok(body) => (STATUS_SUCCESS, body),
            Err(status) => (status, None),
        }
    }

    fn protocol(&self, parameters: &Value, key: u64) -> Result<PinProtocol, u8> {
        let number = required(parameters, key)?
            .as_unsigned()
            .ok_or(STATUS_INVALID_PARAMETER)?;
        if !self.config.pin_protocols.contains(&number) {
            return Err(STATUS_INVALID_PARAMETER);
        }
        PinProtocol::from_number(number).ok_or(STATUS_INVALID_PARAMETER)
    }

    fn shared_secret(&self, protocol: PinProtocol, peer: &Value) -> Result<SharedSecret, u8> {
        pin::agree(protocol, &self.key_agreement, peer).map_err(|_| STATUS_INVALID_PARAMETER)
    }

    fn client_pin(&mut self, parameters: &Value) -> Reply {
        let protocol = self.protocol(parameters, PARAMETER_PROTOCOL)?;
        let subcommand = required(parameters, PARAMETER_SUBCOMMAND)?
            .as_unsigned()
            .ok_or(STATUS_INVALID_PARAMETER)?;
        match subcommand {
            SUBCOMMAND_GET_PIN_RETRIES => Ok(Some(Value::Map(vec![
                (
                    Value::Unsigned(RESPONSE_PIN_RETRIES),
                    Value::Unsigned(self.pin_retries),
                ),
                (
                    Value::Unsigned(RESPONSE_POWER_CYCLE),
                    Value::Bool(self.mismatches >= MISMATCHES_BEFORE_POWER_CYCLE),
                ),
            ]))),
            SUBCOMMAND_GET_UV_RETRIES if self.config.built_in_uv => Ok(Some(Value::Map(vec![(
                Value::Unsigned(RESPONSE_UV_RETRIES),
                Value::Unsigned(MAXIMUM_PIN_RETRIES),
            )]))),
            SUBCOMMAND_GET_KEY_AGREEMENT => Ok(Some(Value::Map(vec![(
                Value::Unsigned(RESPONSE_KEY_AGREEMENT),
                pin::cose_public_key(&self.key_agreement.public_key()),
            )]))),
            SUBCOMMAND_SET_PIN => self.set_pin(protocol, parameters),
            SUBCOMMAND_GET_PIN_TOKEN_WITH_PERMISSIONS | SUBCOMMAND_GET_UV_TOKEN
                if !self.config.pin_uv_auth_token =>
            {
                Err(STATUS_INVALID_SUBCOMMAND)
            }
            SUBCOMMAND_GET_PIN_TOKEN | SUBCOMMAND_GET_PIN_TOKEN_WITH_PERMISSIONS => {
                self.pin_token(protocol, subcommand, parameters)
            }
            SUBCOMMAND_GET_UV_TOKEN if self.config.built_in_uv => {
                self.issue_token(protocol, parameters, subcommand)
            }
            _ => Err(STATUS_INVALID_SUBCOMMAND),
        }
    }

    fn set_pin(&mut self, protocol: PinProtocol, parameters: &Value) -> Reply {
        if self.pin_hash.is_some() {
            return Err(STATUS_NOT_ALLOWED);
        }
        let shared =
            self.shared_secret(protocol, required(parameters, PARAMETER_KEY_AGREEMENT)?)?;
        let new_pin = required_bytes(parameters, PARAMETER_NEW_PIN)?;
        if !shared.verify(new_pin, required_bytes(parameters, PARAMETER_AUTH_PARAM)?) {
            return Err(STATUS_PIN_AUTH_INVALID);
        }
        let padded = shared
            .decrypt(new_pin)
            .map_err(|_| STATUS_INVALID_PARAMETER)?;
        if padded.len() != PADDED_PIN_LENGTH {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let length = padded
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(padded.len());
        if length < pin::MINIMUM_PIN_LENGTH {
            return Err(STATUS_PIN_POLICY_VIOLATION);
        }
        self.pin_hash = Some(*pin::pin_hash(&padded[..length]));
        self.pin_retries = MAXIMUM_PIN_RETRIES;
        Ok(None)
    }

    fn pin_token(&mut self, protocol: PinProtocol, subcommand: u64, parameters: &Value) -> Reply {
        let Some(expected) = self.pin_hash else {
            return Err(STATUS_PIN_NOT_SET);
        };
        if self.pin_retries == 0 {
            return Err(STATUS_PIN_BLOCKED);
        }
        if self.mismatches >= MISMATCHES_BEFORE_POWER_CYCLE {
            return Err(STATUS_PIN_AUTH_BLOCKED);
        }
        let shared =
            self.shared_secret(protocol, required(parameters, PARAMETER_KEY_AGREEMENT)?)?;
        let pin_hash = shared
            .decrypt(required_bytes(parameters, PARAMETER_PIN_HASH)?)
            .map_err(|_| STATUS_INVALID_PARAMETER)?;
        self.pin_retries -= 1;
        if pin_hash[..] != expected[..] {
            self.mismatches += 1;
            self.key_agreement = new_key_agreement();
            return Err(if self.pin_retries == 0 {
                STATUS_PIN_BLOCKED
            } else if self.mismatches >= MISMATCHES_BEFORE_POWER_CYCLE {
                STATUS_PIN_AUTH_BLOCKED
            } else {
                STATUS_PIN_INVALID
            });
        }
        self.pin_retries = MAXIMUM_PIN_RETRIES;
        self.mismatches = 0;
        self.issue_token(protocol, parameters, subcommand)
    }

    fn issue_token(&mut self, protocol: PinProtocol, parameters: &Value, subcommand: u64) -> Reply {
        let shared =
            self.shared_secret(protocol, required(parameters, PARAMETER_KEY_AGREEMENT)?)?;
        let (permissions, rp_id) = if subcommand == SUBCOMMAND_GET_PIN_TOKEN {
            (PERMISSION_MAKE_CREDENTIAL | PERMISSION_GET_ASSERTION, None)
        } else {
            let permissions = required(parameters, PARAMETER_PERMISSIONS)?
                .as_unsigned()
                .filter(|permissions| *permissions != 0)
                .ok_or(STATUS_INVALID_PARAMETER)?;
            let rp_id = parameter(parameters, PARAMETER_RP_ID)
                .map(|value| {
                    value
                        .as_text()
                        .map(str::to_owned)
                        .ok_or(STATUS_INVALID_PARAMETER)
                })
                .transpose()?;
            (permissions, rp_id)
        };
        let value = Zeroizing::new(random::<TOKEN_LENGTH>());
        let encrypted = shared
            .encrypt(&value[..])
            .map_err(|_| STATUS_INVALID_PARAMETER)?;
        self.token = Some(Token {
            value,
            protocol,
            permissions,
            rp_id,
        });
        Ok(Some(Value::Map(vec![(
            Value::Unsigned(RESPONSE_TOKEN),
            Value::Bytes(encrypted),
        )])))
    }

    fn check_token(
        &mut self,
        parameters: &Value,
        auth_key: u64,
        protocol_key: u64,
        client_data_hash: &[u8],
        permission: u64,
        rp_id: &str,
    ) -> Result<bool, u8> {
        let Some(auth) = parameter(parameters, auth_key) else {
            return Ok(false);
        };
        let auth = auth.as_bytes().ok_or(STATUS_INVALID_PARAMETER)?;
        let protocol = self.protocol(parameters, protocol_key)?;
        let token = self.token.as_mut().ok_or(STATUS_PIN_AUTH_INVALID)?;
        if token.protocol != protocol
            || !pin::verify(protocol, &token.value[..], client_data_hash, auth)
        {
            return Err(STATUS_PIN_AUTH_INVALID);
        }
        if token.permissions & permission == 0 {
            return Err(STATUS_PIN_AUTH_INVALID);
        }
        match &token.rp_id {
            Some(bound) if bound != rp_id => return Err(STATUS_PIN_AUTH_INVALID),
            Some(_) => {}
            None => token.rp_id = Some(rp_id.to_owned()),
        }
        Ok(true)
    }

    fn user_verified(
        &mut self,
        parameters: &Value,
        keys: (u64, u64, u64),
        client_data_hash: &[u8],
        permission: u64,
        rp_id: &str,
    ) -> Result<bool, u8> {
        let (auth_key, protocol_key, options_key) = keys;
        let by_token = self.check_token(
            parameters,
            auth_key,
            protocol_key,
            client_data_hash,
            permission,
            rp_id,
        )?;
        let by_option = option(parameters, options_key, OPTION_UV)?.unwrap_or(false);
        if by_option && !self.config.built_in_uv {
            return Err(STATUS_UNSUPPORTED_OPTION);
        }
        Ok(by_token || by_option)
    }

    fn touch(&mut self) -> Result<(), u8> {
        if self.deny {
            return Err(STATUS_OPERATION_DENIED);
        }
        self.touches += 1;
        Ok(())
    }

    fn credential_id(&self, rp_id: &str, cred_protect: u8) -> Vec<u8> {
        let nonce = random::<NONCE_LENGTH>();
        let tag = mac(
            &self.master[..],
            &[ID_CONTEXT, &nonce, &[cred_protect], &rp_id_hash(rp_id)],
        );
        let mut id = Vec::with_capacity(CREDENTIAL_ID_LENGTH);
        id.extend_from_slice(&nonce);
        id.push(cred_protect);
        id.extend_from_slice(&tag[..TAG_LENGTH]);
        id
    }

    fn cred_protect_of(&self, id: &[u8], rp_id: &str) -> Option<u8> {
        if id.len() != CREDENTIAL_ID_LENGTH {
            return None;
        }
        let (nonce, rest) = id.split_at(NONCE_LENGTH);
        let (cred_protect, tag) = rest.split_at(1);
        let expected = mac(
            &self.master[..],
            &[ID_CONTEXT, nonce, cred_protect, &rp_id_hash(rp_id)],
        );
        (expected[..TAG_LENGTH] == *tag).then_some(cred_protect[0])
    }

    fn signing_key(&self, id: &[u8]) -> SigningKey {
        SigningKey::from_bytes(&mac(&self.master[..], &[SIGNING_CONTEXT, id]))
    }

    fn hmac_secret(&self, id: &[u8], user_verified: bool, input: &Value) -> Result<Value, u8> {
        let protocol_number = parameter(input, HMAC_SECRET_PROTOCOL)
            .map(|value| value.as_unsigned().ok_or(STATUS_INVALID_PARAMETER))
            .transpose()?
            .unwrap_or(1);
        let protocol = PinProtocol::from_number(protocol_number)
            .filter(|_| self.config.pin_protocols.contains(&protocol_number))
            .ok_or(STATUS_INVALID_PARAMETER)?;
        let shared = self.shared_secret(protocol, required(input, HMAC_SECRET_KEY_AGREEMENT)?)?;
        let salt_encrypted = required_bytes(input, HMAC_SECRET_SALT_ENCRYPTED)?;
        if !shared.verify(
            salt_encrypted,
            required_bytes(input, HMAC_SECRET_SALT_AUTH)?,
        ) {
            return Err(STATUS_PIN_AUTH_INVALID);
        }
        let salts = shared
            .decrypt(salt_encrypted)
            .map_err(|_| STATUS_INVALID_PARAMETER)?;
        if salts.len() != HMAC_SECRET_LENGTH && salts.len() != 2 * HMAC_SECRET_LENGTH {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let context = if user_verified {
            WITH_UV_CONTEXT
        } else {
            WITHOUT_UV_CONTEXT
        };
        let cred_random = Zeroizing::new(mac(&self.master[..], &[context, id]));
        let mut output = Zeroizing::new(Vec::new());
        for salt in salts.chunks(HMAC_SECRET_LENGTH) {
            output.extend_from_slice(&mac(&cred_random[..], &[salt]));
        }
        Ok(Value::Bytes(
            shared
                .encrypt(&output)
                .map_err(|_| STATUS_INVALID_PARAMETER)?,
        ))
    }

    fn authenticator_data(
        rp_id: &str,
        flags: u8,
        attested: Option<(&[u8], &SigningKey)>,
        extensions: &[(Value, Value)],
    ) -> Vec<u8> {
        let mut data = rp_id_hash(rp_id).to_vec();
        let mut flags = flags;
        if attested.is_some() {
            flags |= FLAG_ATTESTED_CREDENTIAL;
        }
        if !extensions.is_empty() {
            flags |= FLAG_EXTENSIONS;
        }
        data.push(flags);
        data.extend_from_slice(&0_u32.to_be_bytes());
        if let Some((id, key)) = attested {
            data.extend_from_slice(&SOFT_AAGUID);
            let length = u16::try_from(id.len()).expect("credential IDs are short");
            data.extend_from_slice(&length.to_be_bytes());
            data.extend_from_slice(id);
            cbor::encode_into(
                &Value::Map(vec![
                    (
                        Value::integer(COSE_KEY_TYPE),
                        Value::integer(COSE_KEY_TYPE_OKP),
                    ),
                    (
                        Value::integer(COSE_ALGORITHM),
                        Value::integer(ALGORITHM_EDDSA),
                    ),
                    (
                        Value::integer(COSE_CURVE),
                        Value::integer(COSE_CURVE_ED25519),
                    ),
                    (
                        Value::integer(COSE_X),
                        Value::Bytes(key.verifying_key().to_bytes().to_vec()),
                    ),
                ]),
                &mut data,
            );
        }
        if !extensions.is_empty() {
            cbor::encode_into(&Value::Map(extensions.to_vec()), &mut data);
        }
        data
    }

    fn requested_extensions<'a>(
        &self,
        extensions: Option<&'a Value>,
    ) -> Result<(bool, Option<u64>, Option<&'a Value>), u8> {
        let extension = |name| extensions.and_then(|extensions| extensions.get_text_key(name));
        let wants_hmac_secret = extension(EXTENSION_HMAC_SECRET) == Some(&Value::Bool(true));
        let cred_protect = extension(EXTENSION_CRED_PROTECT)
            .map(|level| {
                level
                    .as_unsigned()
                    .filter(|level| {
                        (CRED_PROTECT_UV_OPTIONAL..=CRED_PROTECT_UV_REQUIRED).contains(level)
                    })
                    .ok_or(STATUS_INVALID_PARAMETER)
            })
            .transpose()?;
        let mc_input = extension(EXTENSION_HMAC_SECRET_MC)
            .filter(|_| self.config.hmac_secret_mc && wants_hmac_secret);
        Ok((wants_hmac_secret, cred_protect, mc_input))
    }

    fn excluded(&self, parameters: &Value, rp_id: &str, user_verified: bool) -> Result<bool, u8> {
        let exclude_list = parameter(parameters, MAKE_CREDENTIAL_EXCLUDE_LIST)
            .and_then(Value::as_array)
            .unwrap_or_default();
        if u64::try_from(exclude_list.len()).unwrap_or(u64::MAX)
            > self.config.maximum_credentials_in_list
        {
            return Err(STATUS_LIMIT_EXCEEDED);
        }
        Ok(exclude_list
            .iter()
            .filter_map(|entry| entry.get_text_key("id").and_then(Value::as_bytes))
            .any(|id| {
                self.cred_protect_of(id, rp_id).is_some_and(|level| {
                    u64::from(level) < CRED_PROTECT_UV_REQUIRED || user_verified
                })
            }))
    }

    fn make_credential(&mut self, parameters: &Value) -> Reply {
        let client_data_hash =
            required_bytes(parameters, MAKE_CREDENTIAL_CLIENT_DATA_HASH)?.to_vec();
        let rp_id = required(parameters, MAKE_CREDENTIAL_RP)?
            .get_text_key("id")
            .and_then(Value::as_text)
            .ok_or(STATUS_INVALID_PARAMETER)?
            .to_owned();
        required(parameters, MAKE_CREDENTIAL_USER)?;
        let algorithms = required(parameters, MAKE_CREDENTIAL_PARAMETERS)?
            .as_array()
            .ok_or(STATUS_INVALID_PARAMETER)?;
        if !algorithms.iter().any(|entry| {
            matches!(
                entry.get_text_key("alg"),
                Some(algorithm) if *algorithm == Value::integer(ALGORITHM_EDDSA)
                    || *algorithm == Value::integer(ALGORITHM_ES256)
            )
        }) {
            return Err(STATUS_UNSUPPORTED_ALGORITHM);
        }
        if parameter(parameters, MAKE_CREDENTIAL_AUTH_PARAM) == Some(&Value::Bytes(Vec::new())) {
            self.touch()?;
            return Err(if self.pin_hash.is_some() {
                STATUS_PIN_INVALID
            } else {
                STATUS_PIN_NOT_SET
            });
        }
        if option(parameters, MAKE_CREDENTIAL_OPTIONS, OPTION_UP)? == Some(false)
            || option(parameters, MAKE_CREDENTIAL_OPTIONS, OPTION_RK)? == Some(true)
        {
            return Err(STATUS_INVALID_OPTION);
        }
        let user_verified = self.user_verified(
            parameters,
            (
                MAKE_CREDENTIAL_AUTH_PARAM,
                MAKE_CREDENTIAL_PROTOCOL,
                MAKE_CREDENTIAL_OPTIONS,
            ),
            &client_data_hash,
            PERMISSION_MAKE_CREDENTIAL,
            &rp_id,
        )?;
        let uv_needed = self.config.always_uv
            || (self.pin_hash.is_some() && !self.config.make_credential_uv_not_required);
        if uv_needed && !user_verified {
            return Err(STATUS_PIN_REQUIRED);
        }
        let excluded = self.excluded(parameters, &rp_id, user_verified)?;
        let (wants_hmac_secret, cred_protect, mc_input) =
            self.requested_extensions(parameter(parameters, MAKE_CREDENTIAL_EXTENSIONS))?;
        self.touch()?;
        if excluded {
            return Err(STATUS_CREDENTIAL_EXCLUDED);
        }
        let level = u8::try_from(cred_protect.unwrap_or(CRED_PROTECT_UV_OPTIONAL))
            .expect("the level was checked");
        let id = self.credential_id(&rp_id, level);
        let key = self.signing_key(&id);
        let mut output_extensions = Vec::new();
        if wants_hmac_secret {
            output_extensions.push((Value::text(EXTENSION_HMAC_SECRET), Value::Bool(true)));
        }
        if let Some(level) = cred_protect {
            output_extensions.push((Value::text(EXTENSION_CRED_PROTECT), Value::Unsigned(level)));
        }
        if let Some(input) = mc_input {
            output_extensions.push((
                Value::text(EXTENSION_HMAC_SECRET_MC),
                self.hmac_secret(&id, user_verified, input)?,
            ));
        }
        let mut flags = FLAG_USER_PRESENT;
        if user_verified {
            flags |= FLAG_USER_VERIFIED;
        }
        let auth_data =
            Self::authenticator_data(&rp_id, flags, Some((&id, &key)), &output_extensions);
        Ok(Some(Value::Map(vec![
            (
                Value::Unsigned(MAKE_CREDENTIAL_RESPONSE_FORMAT),
                Value::text(ATTESTATION_FORMAT_NONE),
            ),
            (
                Value::Unsigned(MAKE_CREDENTIAL_RESPONSE_AUTH_DATA),
                Value::Bytes(auth_data),
            ),
            (
                Value::Unsigned(MAKE_CREDENTIAL_RESPONSE_ATTESTATION),
                Value::Map(Vec::new()),
            ),
        ])))
    }

    fn get_assertion(&mut self, parameters: &Value) -> Reply {
        let rp_id = required(parameters, GET_ASSERTION_RP_ID)?
            .as_text()
            .ok_or(STATUS_INVALID_PARAMETER)?
            .to_owned();
        let client_data_hash = required_bytes(parameters, GET_ASSERTION_CLIENT_DATA_HASH)?.to_vec();
        let user_verified = self.user_verified(
            parameters,
            (
                GET_ASSERTION_AUTH_PARAM,
                GET_ASSERTION_PROTOCOL,
                GET_ASSERTION_OPTIONS,
            ),
            &client_data_hash,
            PERMISSION_GET_ASSERTION,
            &rp_id,
        )?;
        if self.config.always_uv && !user_verified {
            return Err(STATUS_PIN_REQUIRED);
        }
        let user_present = option(parameters, GET_ASSERTION_OPTIONS, OPTION_UP)?.unwrap_or(true);
        let allow_list = parameter(parameters, GET_ASSERTION_ALLOW_LIST)
            .and_then(Value::as_array)
            .unwrap_or_default();
        if u64::try_from(allow_list.len()).unwrap_or(u64::MAX)
            > self.config.maximum_credentials_in_list
        {
            return Err(STATUS_LIMIT_EXCEEDED);
        }
        let found = allow_list
            .iter()
            .filter_map(|entry| entry.get_text_key("id").and_then(Value::as_bytes))
            .find_map(|id| {
                let level = self.cred_protect_of(id, &rp_id)?;
                (u64::from(level) < CRED_PROTECT_UV_REQUIRED || user_verified).then(|| id.to_vec())
            });
        let Some(id) = found else {
            return Err(STATUS_NO_CREDENTIALS);
        };
        let mut output_extensions = Vec::new();
        if let Some(input) = parameter(parameters, GET_ASSERTION_EXTENSIONS)
            .and_then(|extensions| extensions.get_text_key(EXTENSION_HMAC_SECRET))
        {
            output_extensions.push((
                Value::text(EXTENSION_HMAC_SECRET),
                self.hmac_secret(&id, user_verified, input)?,
            ));
        }
        let mut flags = 0;
        if user_present {
            self.touch()?;
            flags |= FLAG_USER_PRESENT;
        }
        if user_verified {
            flags |= FLAG_USER_VERIFIED;
        }
        let auth_data = Self::authenticator_data(&rp_id, flags, None, &output_extensions);
        let mut signed = auth_data.clone();
        signed.extend_from_slice(&client_data_hash);
        let key = self.signing_key(&id);
        let signature = key.sign(&signed).to_bytes().to_vec();
        Ok(Some(Value::Map(vec![
            (
                Value::Unsigned(GET_ASSERTION_RESPONSE_CREDENTIAL),
                Value::Map(vec![
                    (Value::text("id"), Value::Bytes(id)),
                    (Value::text("type"), Value::text(CREDENTIAL_TYPE)),
                ]),
            ),
            (
                Value::Unsigned(GET_ASSERTION_RESPONSE_AUTH_DATA),
                Value::Bytes(auth_data),
            ),
            (
                Value::Unsigned(GET_ASSERTION_RESPONSE_SIGNATURE),
                Value::Bytes(signature),
            ),
        ])))
    }
}
