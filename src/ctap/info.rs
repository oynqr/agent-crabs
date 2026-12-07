use super::cbor::Value;
use super::device::CtapError;

pub(crate) const COMMAND_GET_INFO: u8 = 0x04;
pub(crate) const AAGUID_LENGTH: usize = 16;
pub(crate) const KEY_VERSIONS: u64 = 0x01;
pub(crate) const KEY_EXTENSIONS: u64 = 0x02;
pub(crate) const KEY_AAGUID: u64 = 0x03;
pub(crate) const KEY_OPTIONS: u64 = 0x04;
pub(crate) const KEY_MAXIMUM_MESSAGE_SIZE: u64 = 0x05;
pub(crate) const KEY_PIN_PROTOCOLS: u64 = 0x06;
pub(crate) const KEY_MAXIMUM_CREDENTIAL_COUNT: u64 = 0x07;
pub(crate) const KEY_MAXIMUM_CREDENTIAL_ID_LENGTH: u64 = 0x08;
pub(crate) const KEY_FIRMWARE_VERSION: u64 = 0x0e;
const DEFAULT_MAXIMUM_MESSAGE_SIZE: u64 = 1024;
const MAXIMUM_LIST_ENTRIES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OptionState {
    #[default]
    Unsupported,
    Disabled,
    Enabled,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Info {
    pub(crate) versions: Vec<String>,
    pub(crate) extensions: Vec<String>,
    pub aaguid: [u8; AAGUID_LENGTH],
    pub client_pin: OptionState,
    pub(crate) user_verification: OptionState,
    pub(crate) always_uv: OptionState,
    pub(crate) pin_uv_auth_token: OptionState,
    pub(crate) make_credential_uv_not_required: OptionState,
    pub(crate) no_mc_ga_permissions_with_client_pin: OptionState,
    pub credential_protect: bool,
    pub(crate) authenticator_selection: bool,
    pub(crate) maximum_message_size: u64,
    pub pin_protocols: Vec<u64>,
    pub(crate) maximum_credential_count: Option<u64>,
    pub(crate) maximum_credential_id_length: Option<u64>,
    pub(crate) firmware_version: Option<u64>,
}

const VERSION_FIDO_2_1: &str = "FIDO_2_1";
const VERSION_FIDO_2_2: &str = "FIDO_2_2";
pub(crate) const EXTENSION_HMAC_SECRET: &str = "hmac-secret";
pub(crate) const EXTENSION_HMAC_SECRET_MC: &str = "hmac-secret-mc";
pub(crate) const EXTENSION_CRED_PROTECT: &str = "credProtect";

fn texts(value: Option<&Value>, field: &'static str) -> Result<Vec<String>, CtapError> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let items = value.as_array().ok_or(CtapError::Protocol(field))?;
    if items.len() > MAXIMUM_LIST_ENTRIES {
        return Err(CtapError::Protocol(field));
    }
    items
        .iter()
        .map(|item| {
            item.as_text()
                .map(str::to_owned)
                .ok_or(CtapError::Protocol(field))
        })
        .collect()
}

fn option(options: Option<&Value>, name: &str) -> Result<OptionState, CtapError> {
    match options.and_then(|options| options.get_text_key(name)) {
        None => Ok(OptionState::Unsupported),
        Some(Value::Bool(false)) => Ok(OptionState::Disabled),
        Some(Value::Bool(true)) => Ok(OptionState::Enabled),
        Some(_) => Err(CtapError::Protocol("an option isn't a boolean")),
    }
}

fn unsigned(value: Option<&Value>, field: &'static str) -> Result<Option<u64>, CtapError> {
    value
        .map(|value| value.as_unsigned().ok_or(CtapError::Protocol(field)))
        .transpose()
}

impl Info {
    pub fn parse(value: &Value) -> Result<Self, CtapError> {
        if value.as_map().is_none() {
            return Err(CtapError::Protocol("getInfo didn't return a map"));
        }
        let versions = texts(
            value.get_unsigned_key(KEY_VERSIONS),
            "the versions aren't valid",
        )?;
        if versions.is_empty() {
            return Err(CtapError::Protocol("getInfo has no versions"));
        }
        let extensions = texts(
            value.get_unsigned_key(KEY_EXTENSIONS),
            "the extensions aren't valid",
        )?;
        let aaguid = value
            .get_unsigned_key(KEY_AAGUID)
            .and_then(Value::as_bytes)
            .and_then(|bytes| <[u8; AAGUID_LENGTH]>::try_from(bytes).ok())
            .ok_or(CtapError::Protocol("the AAGUID isn't valid"))?;
        let options = value.get_unsigned_key(KEY_OPTIONS);
        if options.is_some_and(|options| options.as_map().is_none()) {
            return Err(CtapError::Protocol("the options aren't a map"));
        }
        let pin_protocols = match value.get_unsigned_key(KEY_PIN_PROTOCOLS) {
            None => Vec::new(),
            Some(protocols) => protocols
                .as_array()
                .filter(|items| items.len() <= MAXIMUM_LIST_ENTRIES)
                .ok_or(CtapError::Protocol("the PIN protocols aren't valid"))?
                .iter()
                .map(|item| {
                    item.as_unsigned()
                        .ok_or(CtapError::Protocol("the PIN protocols aren't valid"))
                })
                .collect::<Result<_, _>>()?,
        };
        let newer = versions
            .iter()
            .any(|version| version == VERSION_FIDO_2_1 || version == VERSION_FIDO_2_2);
        Ok(Self {
            aaguid,
            client_pin: option(options, "clientPin")?,
            user_verification: option(options, "uv")?,
            always_uv: option(options, "alwaysUv")?,
            pin_uv_auth_token: option(options, "pinUvAuthToken")?,
            make_credential_uv_not_required: option(options, "makeCredUvNotRqd")?,
            no_mc_ga_permissions_with_client_pin: option(
                options,
                "noMcGaPermissionsWithClientPin",
            )?,
            credential_protect: extensions.iter().any(|name| name == EXTENSION_CRED_PROTECT),
            authenticator_selection: newer,
            maximum_message_size: unsigned(
                value.get_unsigned_key(KEY_MAXIMUM_MESSAGE_SIZE),
                "the maximum message size isn't valid",
            )?
            .unwrap_or(DEFAULT_MAXIMUM_MESSAGE_SIZE),
            pin_protocols,
            maximum_credential_count: unsigned(
                value.get_unsigned_key(KEY_MAXIMUM_CREDENTIAL_COUNT),
                "the maximum credential count isn't valid",
            )?,
            maximum_credential_id_length: unsigned(
                value.get_unsigned_key(KEY_MAXIMUM_CREDENTIAL_ID_LENGTH),
                "the maximum credential ID length isn't valid",
            )?,
            firmware_version: unsigned(
                value.get_unsigned_key(KEY_FIRMWARE_VERSION),
                "the firmware version isn't valid",
            )?,
            versions,
            extensions,
        })
    }

    pub(crate) fn has_extension(&self, name: &str) -> bool {
        self.extensions.iter().any(|extension| extension == name)
    }

    pub fn supports_hmac_secret(&self) -> bool {
        self.has_extension(EXTENSION_HMAC_SECRET)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(items: &[&str]) -> Value {
        Value::Array(items.iter().map(|item| Value::text(item)).collect())
    }

    fn example() -> Value {
        Value::Map(vec![
            (
                Value::Unsigned(1),
                texts(&["U2F_V2", "FIDO_2_0", "FIDO_2_1"]),
            ),
            (Value::Unsigned(2), texts(&["credProtect", "hmac-secret"])),
            (Value::Unsigned(3), Value::Bytes(vec![7; 16])),
            (
                Value::Unsigned(4),
                Value::Map(vec![
                    (Value::text("rk"), Value::Bool(true)),
                    (Value::text("clientPin"), Value::Bool(true)),
                    (Value::text("alwaysUv"), Value::Bool(false)),
                ]),
            ),
            (Value::Unsigned(5), Value::Unsigned(1200)),
            (
                Value::Unsigned(6),
                Value::Array(vec![Value::Unsigned(2), Value::Unsigned(1)]),
            ),
            (Value::Unsigned(7), Value::Unsigned(8)),
            (Value::Unsigned(8), Value::Unsigned(128)),
        ])
    }

    #[test]
    fn a_typical_response_is_parsed() {
        let info = Info::parse(&example()).unwrap();
        assert_eq!(info.aaguid, [7; 16]);
        assert!(info.supports_hmac_secret());
        assert!(info.credential_protect);
        assert!(info.authenticator_selection);
        assert_eq!(info.client_pin, OptionState::Enabled);
        assert_eq!(info.always_uv, OptionState::Disabled);
        assert_eq!(info.user_verification, OptionState::Unsupported);
        assert_eq!(info.maximum_message_size, 1200);
        assert_eq!(info.pin_protocols, [2, 1]);
        assert_eq!(info.maximum_credential_count, Some(8));
        assert_eq!(info.maximum_credential_id_length, Some(128));
        assert_eq!(info.firmware_version, None);
    }

    #[test]
    fn defaults_apply_to_missing_fields() {
        let value = Value::Map(vec![
            (Value::Unsigned(1), texts(&["FIDO_2_0"])),
            (Value::Unsigned(3), Value::Bytes(vec![0; 16])),
        ]);
        let info = Info::parse(&value).unwrap();
        assert!(!info.supports_hmac_secret());
        assert!(!info.authenticator_selection);
        assert_eq!(info.maximum_message_size, 1024);
        assert_eq!(info.pin_protocols, Vec::<u64>::new());
    }

    #[test]
    fn invalid_responses_are_rejected() {
        let mut short_aaguid = example();
        if let Value::Map(entries) = &mut short_aaguid {
            entries[2].1 = Value::Bytes(vec![0; 15]);
        }
        assert!(Info::parse(&short_aaguid).is_err());
        let mut bad_option = example();
        if let Value::Map(entries) = &mut bad_option {
            entries[3].1 = Value::Map(vec![(Value::text("clientPin"), Value::Unsigned(1))]);
        }
        assert!(Info::parse(&bad_option).is_err());
        assert!(Info::parse(&Value::Map(Vec::new())).is_err());
        assert!(Info::parse(&Value::Unsigned(0)).is_err());
    }
}
