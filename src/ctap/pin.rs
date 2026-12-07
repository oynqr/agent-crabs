use std::fmt;
use std::time::Instant;

use aes::Aes256;
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use getrandom::SysRng;
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use p256::PublicKey;
use p256::ecdh::EphemeralSecret;
use p256::elliptic_curve::Generate;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::cbor::Value;
use super::device::{CtapError, Device, NoObserver, Transport};
use super::info::{Info, OptionState};

pub(crate) const COMMAND_CLIENT_PIN: u8 = 0x06;
pub(crate) const BLOCK_LENGTH: usize = 16;
pub(crate) const KEY_LENGTH: usize = 32;
pub(crate) const PROTOCOL_TWO_TOKEN_LENGTH: usize = 32;
pub(crate) const MAXIMUM_PROTOCOL_ONE_TOKEN_LENGTH: usize = 64;
pub(crate) const PIN_HASH_LENGTH: usize = 16;
pub(crate) const PADDED_PIN_LENGTH: usize = 64;
pub(crate) const MINIMUM_PIN_LENGTH: usize = 4;
pub(crate) const MAXIMUM_PIN_LENGTH: usize = 63;
const COORDINATE_LENGTH: usize = 32;
const SEC1_UNCOMPRESSED: u8 = 0x04;
const PROTOCOL_ONE_TAG_LENGTH: usize = 16;
const HKDF_SALT: [u8; KEY_LENGTH] = [0; KEY_LENGTH];
const HMAC_KEY_INFO: &[u8] = b"CTAP2 HMAC key";
const AES_KEY_INFO: &[u8] = b"CTAP2 AES key";

pub(crate) const COSE_KEY_TYPE: i64 = 1;
pub(crate) const COSE_ALGORITHM: i64 = 3;
pub(crate) const COSE_CURVE: i64 = -1;
pub(crate) const COSE_X: i64 = -2;
pub(crate) const COSE_Y: i64 = -3;
pub(crate) const COSE_KEY_TYPE_EC2: i64 = 2;
pub(crate) const COSE_ALGORITHM_ECDH_ES_HKDF_256: i64 = -25;
pub(crate) const COSE_CURVE_P256: i64 = 1;

pub(crate) const PARAMETER_PROTOCOL: u64 = 0x01;
pub(crate) const PARAMETER_SUBCOMMAND: u64 = 0x02;
pub(crate) const PARAMETER_KEY_AGREEMENT: u64 = 0x03;
pub(crate) const PARAMETER_AUTH_PARAM: u64 = 0x04;
pub(crate) const PARAMETER_NEW_PIN: u64 = 0x05;
pub(crate) const PARAMETER_PIN_HASH: u64 = 0x06;
pub(crate) const PARAMETER_PERMISSIONS: u64 = 0x09;
pub(crate) const PARAMETER_RP_ID: u64 = 0x0a;
pub(crate) const RESPONSE_KEY_AGREEMENT: u64 = 0x01;
pub(crate) const RESPONSE_TOKEN: u64 = 0x02;
pub(crate) const RESPONSE_PIN_RETRIES: u64 = 0x03;
pub(crate) const RESPONSE_POWER_CYCLE: u64 = 0x04;
#[cfg(any(test, feature = "soft-authenticator"))]
pub(crate) const RESPONSE_UV_RETRIES: u64 = 0x05;

pub(crate) const SUBCOMMAND_GET_PIN_RETRIES: u64 = 0x01;
pub(crate) const SUBCOMMAND_GET_KEY_AGREEMENT: u64 = 0x02;
pub(crate) const SUBCOMMAND_SET_PIN: u64 = 0x03;
pub(crate) const SUBCOMMAND_GET_PIN_TOKEN: u64 = 0x05;
#[cfg(any(test, feature = "soft-authenticator"))]
pub(crate) const SUBCOMMAND_GET_UV_TOKEN: u64 = 0x06;
#[cfg(any(test, feature = "soft-authenticator"))]
pub(crate) const SUBCOMMAND_GET_UV_RETRIES: u64 = 0x07;
pub(crate) const SUBCOMMAND_GET_PIN_TOKEN_WITH_PERMISSIONS: u64 = 0x09;

pub const PERMISSION_MAKE_CREDENTIAL: u64 = 0x01;
pub const PERMISSION_GET_ASSERTION: u64 = 0x02;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinProtocol {
    One,
    Two,
}

impl PinProtocol {
    pub const fn number(self) -> u64 {
        match self {
            Self::One => 1,
            Self::Two => 2,
        }
    }

    #[cfg(any(test, feature = "soft-authenticator"))]
    pub(crate) const fn from_number(number: u64) -> Option<Self> {
        match number {
            1 => Some(Self::One),
            2 => Some(Self::Two),
            _ => None,
        }
    }

    pub fn preferred(supported: &[u64]) -> Option<Self> {
        if supported.is_empty() {
            return Some(Self::One);
        }
        [Self::Two, Self::One]
            .into_iter()
            .find(|protocol| supported.contains(&protocol.number()))
    }
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> Hmac<Sha256> {
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC accepts keys of any length");
    mac.update(message);
    mac
}

pub(crate) fn authenticate(protocol: PinProtocol, key: &[u8], message: &[u8]) -> Vec<u8> {
    let tag = hmac_sha256(key, message).finalize().into_bytes();
    match protocol {
        PinProtocol::One => tag[..PROTOCOL_ONE_TAG_LENGTH].to_vec(),
        PinProtocol::Two => tag.to_vec(),
    }
}

pub fn verify(protocol: PinProtocol, key: &[u8], message: &[u8], tag: &[u8]) -> bool {
    let mac = hmac_sha256(key, message);
    match protocol {
        PinProtocol::One => {
            tag.len() == PROTOCOL_ONE_TAG_LENGTH && mac.verify_truncated_left(tag).is_ok()
        }
        PinProtocol::Two => mac.verify_slice(tag).is_ok(),
    }
}

fn cbc_encrypt(key: &[u8; KEY_LENGTH], iv: &[u8; BLOCK_LENGTH], data: &mut [u8]) {
    let mut encryptor = cbc::Encryptor::<Aes256>::new(key.into(), iv.into());
    let (blocks, _) = data.as_chunks_mut::<BLOCK_LENGTH>();
    for block in blocks {
        encryptor.encrypt_block(block.into());
    }
}

fn cbc_decrypt(key: &[u8; KEY_LENGTH], iv: &[u8; BLOCK_LENGTH], data: &mut [u8]) {
    let mut decryptor = cbc::Decryptor::<Aes256>::new(key.into(), iv.into());
    let (blocks, _) = data.as_chunks_mut::<BLOCK_LENGTH>();
    for block in blocks {
        decryptor.decrypt_block(block.into());
    }
}

pub(crate) struct SharedSecret {
    protocol: PinProtocol,
    hmac_key: Zeroizing<[u8; KEY_LENGTH]>,
    aes_key: Zeroizing<[u8; KEY_LENGTH]>,
}

impl fmt::Debug for SharedSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "SharedSecret({:?}, ..)", self.protocol)
    }
}

impl SharedSecret {
    pub fn derive(protocol: PinProtocol, z: &[u8]) -> Self {
        let mut hmac_key = Zeroizing::new([0; KEY_LENGTH]);
        let mut aes_key = Zeroizing::new([0; KEY_LENGTH]);
        match protocol {
            PinProtocol::One => {
                Sha256::new()
                    .chain_update(z)
                    .finalize_into((&mut *hmac_key).into());
                aes_key.copy_from_slice(&*hmac_key);
            }
            PinProtocol::Two => {
                let hkdf = Hkdf::<Sha256>::new(Some(&HKDF_SALT), z);
                hkdf.expand(HMAC_KEY_INFO, &mut hmac_key[..])
                    .expect("HKDF can expand 32 bytes");
                hkdf.expand(AES_KEY_INFO, &mut aes_key[..])
                    .expect("HKDF can expand 32 bytes");
            }
        }
        Self {
            protocol,
            hmac_key,
            aes_key,
        }
    }

    pub const fn protocol(&self) -> PinProtocol {
        self.protocol
    }

    pub(crate) fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>, CtapError> {
        if !plaintext.len().is_multiple_of(BLOCK_LENGTH) {
            return Err(CtapError::Protocol(
                "the data isn't a multiple of the block size",
            ));
        }
        let mut iv = [0; BLOCK_LENGTH];
        if self.protocol == PinProtocol::Two {
            getrandom::fill(&mut iv).map_err(randomness_error)?;
        }
        let prefix = if self.protocol == PinProtocol::Two {
            BLOCK_LENGTH
        } else {
            0
        };
        let mut output = vec![0; prefix + plaintext.len()];
        output[..prefix].copy_from_slice(&iv[..prefix]);
        output[prefix..].copy_from_slice(plaintext);
        cbc_encrypt(&self.aes_key, &iv, &mut output[prefix..]);
        Ok(output)
    }

    pub fn decrypt(&self, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, CtapError> {
        let (iv, body) = match self.protocol {
            PinProtocol::One => ([0; BLOCK_LENGTH], ciphertext),
            PinProtocol::Two => {
                let (iv, body) = ciphertext
                    .split_first_chunk::<BLOCK_LENGTH>()
                    .ok_or(CtapError::Protocol("the encrypted data is too short"))?;
                (*iv, body)
            }
        };
        if body.is_empty() || !body.len().is_multiple_of(BLOCK_LENGTH) {
            return Err(CtapError::Protocol("the encrypted data has a wrong length"));
        }
        let mut plaintext = Zeroizing::new(body.to_vec());
        cbc_decrypt(&self.aes_key, &iv, &mut plaintext);
        Ok(plaintext)
    }

    pub(crate) fn authenticate(&self, message: &[u8]) -> Vec<u8> {
        authenticate(self.protocol, &self.hmac_key[..], message)
    }

    #[cfg(any(test, feature = "soft-authenticator"))]
    pub fn verify(&self, message: &[u8], tag: &[u8]) -> bool {
        verify(self.protocol, &self.hmac_key[..], message, tag)
    }
}

pub(crate) fn cose_public_key(public_key: &PublicKey) -> Value {
    let encoded = public_key.to_sec1_bytes();
    let (x, y) = encoded[1..].split_at(COORDINATE_LENGTH);
    Value::Map(vec![
        (
            Value::integer(COSE_KEY_TYPE),
            Value::integer(COSE_KEY_TYPE_EC2),
        ),
        (
            Value::integer(COSE_ALGORITHM),
            Value::integer(COSE_ALGORITHM_ECDH_ES_HKDF_256),
        ),
        (Value::integer(COSE_CURVE), Value::integer(COSE_CURVE_P256)),
        (Value::integer(COSE_X), Value::Bytes(x.to_vec())),
        (Value::integer(COSE_Y), Value::Bytes(y.to_vec())),
    ])
}

pub(crate) fn parse_cose_public_key(value: &Value) -> Result<PublicKey, CtapError> {
    const INVALID: CtapError = CtapError::Protocol("the key agreement key isn't valid");
    let field = |key: i64| value.get(&Value::integer(key));
    if field(COSE_KEY_TYPE) != Some(&Value::integer(COSE_KEY_TYPE_EC2))
        || field(COSE_CURVE) != Some(&Value::integer(COSE_CURVE_P256))
    {
        return Err(INVALID);
    }
    let coordinate = |key: i64| {
        field(key)
            .and_then(Value::as_bytes)
            .filter(|bytes| bytes.len() == COORDINATE_LENGTH)
            .ok_or(INVALID)
    };
    let mut encoded = Vec::with_capacity(1 + 2 * COORDINATE_LENGTH);
    encoded.push(SEC1_UNCOMPRESSED);
    encoded.extend_from_slice(coordinate(COSE_X)?);
    encoded.extend_from_slice(coordinate(COSE_Y)?);
    PublicKey::from_sec1_bytes(&encoded).map_err(|_| INVALID)
}

pub(crate) fn new_key_agreement_secret() -> Result<EphemeralSecret, CtapError> {
    EphemeralSecret::try_generate_from_rng(&mut SysRng).map_err(randomness_error)
}

pub(crate) fn randomness_error(error: getrandom::Error) -> CtapError {
    CtapError::Io(std::io::Error::other(error.to_string()))
}

pub(crate) fn agree(
    protocol: PinProtocol,
    secret: &EphemeralSecret,
    peer: &Value,
) -> Result<SharedSecret, CtapError> {
    let peer = parse_cose_public_key(peer)?;
    let shared = secret.diffie_hellman(&peer);
    Ok(SharedSecret::derive(protocol, shared.raw_secret_bytes()))
}

fn client_pin<T: Transport>(
    device: &mut Device<T>,
    parameters: Vec<(Value, Value)>,
    deadline: Instant,
) -> Result<Option<Value>, CtapError> {
    device.cbor(
        COMMAND_CLIENT_PIN,
        Some(&Value::Map(parameters)),
        deadline,
        &mut NoObserver,
    )
}

fn base_parameters(protocol: PinProtocol, subcommand: u64) -> Vec<(Value, Value)> {
    vec![
        (
            Value::Unsigned(PARAMETER_PROTOCOL),
            Value::Unsigned(protocol.number()),
        ),
        (
            Value::Unsigned(PARAMETER_SUBCOMMAND),
            Value::Unsigned(subcommand),
        ),
    ]
}

pub struct KeyAgreement {
    pub(crate) platform_key: Value,
    pub(crate) shared_secret: SharedSecret,
}

impl fmt::Debug for KeyAgreement {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KeyAgreement")
            .field("shared_secret", &self.shared_secret)
            .finish_non_exhaustive()
    }
}

pub fn key_agreement<T: Transport>(
    device: &mut Device<T>,
    protocol: PinProtocol,
    deadline: Instant,
) -> Result<KeyAgreement, CtapError> {
    let response = client_pin(
        device,
        base_parameters(protocol, SUBCOMMAND_GET_KEY_AGREEMENT),
        deadline,
    )?
    .ok_or(CtapError::Protocol("getKeyAgreement returned no data"))?;
    let peer = response
        .get_unsigned_key(RESPONSE_KEY_AGREEMENT)
        .ok_or(CtapError::Protocol("getKeyAgreement returned no key"))?;
    let secret = new_key_agreement_secret()?;
    let shared_secret = agree(protocol, &secret, peer)?;
    Ok(KeyAgreement {
        platform_key: cose_public_key(&secret.public_key()),
        shared_secret,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Retries {
    pub retries: u64,
    pub(crate) power_cycle_required: bool,
}

pub fn pin_retries<T: Transport>(
    device: &mut Device<T>,
    protocol: PinProtocol,
    deadline: Instant,
) -> Result<Retries, CtapError> {
    let response = client_pin(
        device,
        base_parameters(protocol, SUBCOMMAND_GET_PIN_RETRIES),
        deadline,
    )?
    .ok_or(CtapError::Protocol("getPINRetries returned no data"))?;
    Ok(Retries {
        retries: response
            .get_unsigned_key(RESPONSE_PIN_RETRIES)
            .and_then(Value::as_unsigned)
            .ok_or(CtapError::Protocol("getPINRetries returned no count"))?,
        power_cycle_required: response
            .get_unsigned_key(RESPONSE_POWER_CYCLE)
            .and_then(Value::as_bool)
            .unwrap_or(false),
    })
}

pub struct PinToken {
    protocol: PinProtocol,
    token: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for PinToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "PinToken({:?}, ..)", self.protocol)
    }
}

impl PinToken {
    pub const fn protocol(&self) -> PinProtocol {
        self.protocol
    }

    pub(crate) fn authenticate(&self, message: &[u8]) -> Vec<u8> {
        authenticate(self.protocol, &self.token, message)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Permissions<'a> {
    pub permissions: u64,
    pub rp_id: &'a str,
}

pub(crate) fn pin_hash(pin: &[u8]) -> Zeroizing<[u8; PIN_HASH_LENGTH]> {
    let digest = Zeroizing::new(Sha256::digest(pin));
    let mut hash = Zeroizing::new([0; PIN_HASH_LENGTH]);
    hash.copy_from_slice(&digest[..PIN_HASH_LENGTH]);
    hash
}

fn read_token(response: Option<&Value>, agreement: &KeyAgreement) -> Result<PinToken, CtapError> {
    let encrypted = response
        .and_then(|response| response.get_unsigned_key(RESPONSE_TOKEN))
        .and_then(Value::as_bytes)
        .ok_or(CtapError::Protocol("the response has no PIN token"))?;
    let token = agreement.shared_secret.decrypt(encrypted)?;
    let valid_length = match agreement.shared_secret.protocol() {
        PinProtocol::One => {
            !token.is_empty()
                && token.len().is_multiple_of(BLOCK_LENGTH)
                && token.len() <= MAXIMUM_PROTOCOL_ONE_TOKEN_LENGTH
        }
        PinProtocol::Two => token.len() == PROTOCOL_TWO_TOKEN_LENGTH,
    };
    if !valid_length {
        return Err(CtapError::Protocol("the PIN token has a wrong length"));
    }
    Ok(PinToken {
        protocol: agreement.shared_secret.protocol(),
        token,
    })
}

pub fn pin_token<T: Transport>(
    device: &mut Device<T>,
    protocol: PinProtocol,
    pin: &[u8],
    permissions: Option<Permissions<'_>>,
    deadline: Instant,
) -> Result<PinToken, CtapError> {
    let agreement = key_agreement(device, protocol, deadline)?;
    pin_token_with(device, &agreement, pin, permissions, deadline)
}

pub fn pin_token_with<T: Transport>(
    device: &mut Device<T>,
    agreement: &KeyAgreement,
    pin: &[u8],
    permissions: Option<Permissions<'_>>,
    deadline: Instant,
) -> Result<PinToken, CtapError> {
    let protocol = agreement.shared_secret.protocol();
    let pin_hash_encrypted = agreement.shared_secret.encrypt(&pin_hash(pin)[..])?;
    let subcommand = if permissions.is_some() {
        SUBCOMMAND_GET_PIN_TOKEN_WITH_PERMISSIONS
    } else {
        SUBCOMMAND_GET_PIN_TOKEN
    };
    let mut parameters = base_parameters(protocol, subcommand);
    parameters.push((
        Value::Unsigned(PARAMETER_KEY_AGREEMENT),
        agreement.platform_key.clone(),
    ));
    parameters.push((
        Value::Unsigned(PARAMETER_PIN_HASH),
        Value::Bytes(pin_hash_encrypted),
    ));
    if let Some(permissions) = permissions {
        parameters.push((
            Value::Unsigned(PARAMETER_PERMISSIONS),
            Value::Unsigned(permissions.permissions),
        ));
        parameters.push((
            Value::Unsigned(PARAMETER_RP_ID),
            Value::text(permissions.rp_id),
        ));
    }
    read_token(
        client_pin(device, parameters, deadline)?.as_ref(),
        agreement,
    )
}

pub fn pin_token_for<T: Transport>(
    device: &mut Device<T>,
    info: &Info,
    agreement: &KeyAgreement,
    pin: &[u8],
    permissions: Permissions<'_>,
    deadline: Instant,
) -> Result<PinToken, CtapError> {
    let permissions = (info.pin_uv_auth_token == OptionState::Enabled).then_some(permissions);
    pin_token_with(device, agreement, pin, permissions, deadline)
}

#[cfg(test)]
pub(crate) fn uv_token<T: Transport>(
    device: &mut Device<T>,
    protocol: PinProtocol,
    permissions: Permissions<'_>,
    deadline: Instant,
) -> Result<PinToken, CtapError> {
    let agreement = key_agreement(device, protocol, deadline)?;
    uv_token_with(device, &agreement, permissions, deadline)
}

#[cfg(test)]
pub(crate) fn uv_token_with<T: Transport>(
    device: &mut Device<T>,
    agreement: &KeyAgreement,
    permissions: Permissions<'_>,
    deadline: Instant,
) -> Result<PinToken, CtapError> {
    let protocol = agreement.shared_secret.protocol();
    let mut parameters = base_parameters(protocol, SUBCOMMAND_GET_UV_TOKEN);
    parameters.push((
        Value::Unsigned(PARAMETER_KEY_AGREEMENT),
        agreement.platform_key.clone(),
    ));
    parameters.push((
        Value::Unsigned(PARAMETER_PERMISSIONS),
        Value::Unsigned(permissions.permissions),
    ));
    parameters.push((
        Value::Unsigned(PARAMETER_RP_ID),
        Value::text(permissions.rp_id),
    ));
    read_token(
        client_pin(device, parameters, deadline)?.as_ref(),
        agreement,
    )
}

pub(crate) fn padded_pin(pin: &[u8]) -> Result<Zeroizing<[u8; PADDED_PIN_LENGTH]>, CtapError> {
    if !(MINIMUM_PIN_LENGTH..=MAXIMUM_PIN_LENGTH).contains(&pin.len()) {
        return Err(CtapError::Protocol("the PIN must have 4 to 63 bytes"));
    }
    let mut padded = Zeroizing::new([0; PADDED_PIN_LENGTH]);
    padded[..pin.len()].copy_from_slice(pin);
    Ok(padded)
}

pub fn set_pin<T: Transport>(
    device: &mut Device<T>,
    protocol: PinProtocol,
    pin: &[u8],
    deadline: Instant,
) -> Result<(), CtapError> {
    let padded = padded_pin(pin)?;
    let agreement = key_agreement(device, protocol, deadline)?;
    let new_pin_encrypted = agreement.shared_secret.encrypt(&padded[..])?;
    let auth_param = agreement.shared_secret.authenticate(&new_pin_encrypted);
    let mut parameters = base_parameters(protocol, SUBCOMMAND_SET_PIN);
    parameters.push((
        Value::Unsigned(PARAMETER_KEY_AGREEMENT),
        agreement.platform_key.clone(),
    ));
    parameters.push((
        Value::Unsigned(PARAMETER_AUTH_PARAM),
        Value::Bytes(auth_param),
    ));
    parameters.push((
        Value::Unsigned(PARAMETER_NEW_PIN),
        Value::Bytes(new_pin_encrypted),
    ));
    client_pin(device, parameters, deadline)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(protocol: PinProtocol) -> (SharedSecret, SharedSecret) {
        let platform = new_key_agreement_secret().unwrap();
        let authenticator = new_key_agreement_secret().unwrap();
        let platform_shared = agree(
            protocol,
            &platform,
            &cose_public_key(&authenticator.public_key()),
        )
        .unwrap();
        let authenticator_shared = agree(
            protocol,
            &authenticator,
            &cose_public_key(&platform.public_key()),
        )
        .unwrap();
        (platform_shared, authenticator_shared)
    }

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn known_answers_match_an_independent_implementation() {
        let z: Vec<u8> = (1..=32).collect();
        let message = b"agent-crabs test message 32 byte";
        let cases = [
            (
                PinProtocol::One,
                "a7ddb26a355374452c146a0fb900f6c334698391828e90c634bd0068c797b168",
                "949997a89c51a3f1f478fb2a4857319f",
            ),
            (
                PinProtocol::Two,
                "f0e0d0c0b0a0908070605040302010006a2d4531e39095b7196fb5d34b1e8ac3\
                 dd473f3b515e73142516ca3d7e5f72d6",
                "7d0a24f3cf91307316f2901a474c298b0feff318a0dd2c28017540db5aff4c96",
            ),
        ];
        for (protocol, ciphertext, tag) in cases {
            let shared = SharedSecret::derive(protocol, &z);
            assert_eq!(&shared.decrypt(&hex(ciphertext)).unwrap()[..], message);
            assert_eq!(shared.authenticate(message), hex(tag));
            assert!(shared.verify(message, &hex(tag)));
        }
    }

    #[test]
    fn both_sides_derive_the_same_keys() {
        for protocol in [PinProtocol::One, PinProtocol::Two] {
            let (platform, authenticator) = pair(protocol);
            let message = [7; 32];
            let encrypted = platform.encrypt(&message).unwrap();
            let expected_length = match protocol {
                PinProtocol::One => 32,
                PinProtocol::Two => 48,
            };
            assert_eq!(encrypted.len(), expected_length);
            assert_eq!(&authenticator.decrypt(&encrypted).unwrap()[..], &message);
            let tag = platform.authenticate(&encrypted);
            assert!(authenticator.verify(&encrypted, &tag));
            assert!(!authenticator.verify(b"other", &tag));
        }
    }

    #[test]
    fn protocol_two_uses_a_random_iv() {
        let (platform, _) = pair(PinProtocol::Two);
        assert_ne!(
            platform.encrypt(&[1; 16]).unwrap(),
            platform.encrypt(&[1; 16]).unwrap()
        );
    }

    #[test]
    fn tags_have_the_protocol_length() {
        assert_eq!(authenticate(PinProtocol::One, b"key", b"message").len(), 16);
        assert_eq!(authenticate(PinProtocol::Two, b"key", b"message").len(), 32);
        let tag = authenticate(PinProtocol::One, b"key", b"message");
        assert!(verify(PinProtocol::One, b"key", b"message", &tag));
        assert!(!verify(PinProtocol::One, b"key", b"message", &tag[..15]));
    }

    #[test]
    fn invalid_lengths_are_rejected() {
        let (platform, _) = pair(PinProtocol::Two);
        assert!(platform.encrypt(&[0; 15]).is_err());
        assert!(platform.decrypt(&[0; 16]).is_err());
        assert!(platform.decrypt(&[0; 33]).is_err());
        let (platform, _) = pair(PinProtocol::One);
        assert!(platform.decrypt(&[]).is_err());
    }

    #[test]
    fn invalid_cose_keys_are_rejected() {
        let public = new_key_agreement_secret().unwrap().public_key();
        let valid = cose_public_key(&public);
        assert_eq!(parse_cose_public_key(&valid).unwrap(), public);
        let Value::Map(entries) = valid else {
            panic!("a COSE key is a map");
        };
        let algorithm_index = 1;
        for index in (0..entries.len()).filter(|index| *index != algorithm_index) {
            let mut changed = entries.clone();
            changed[index].1 = Value::Unsigned(99);
            assert!(parse_cose_public_key(&Value::Map(changed)).is_err());
        }
        let mut off_curve = entries.clone();
        off_curve[4].1 = Value::Bytes(vec![1; 32]);
        assert!(parse_cose_public_key(&Value::Map(off_curve)).is_err());
    }

    #[test]
    fn pins_are_padded_and_hashed() {
        assert!(padded_pin(b"123").is_err());
        assert!(padded_pin(&[b'1'; 64]).is_err());
        let padded = padded_pin(b"1234").unwrap();
        assert_eq!(&padded[..5], b"1234\0");
        assert_eq!(
            &pin_hash(b"1234")[..],
            &Sha256::digest(b"1234")[..PIN_HASH_LENGTH]
        );
    }

    #[test]
    fn the_preferred_protocol_is_two() {
        assert_eq!(PinProtocol::preferred(&[1, 2]), Some(PinProtocol::Two));
        assert_eq!(PinProtocol::preferred(&[1]), Some(PinProtocol::One));
        assert_eq!(PinProtocol::preferred(&[]), Some(PinProtocol::One));
        assert_eq!(PinProtocol::preferred(&[3]), None);
    }
}
