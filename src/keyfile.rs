use std::fmt;

use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::{Tag, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::armor;
use crate::composite::mldsa87_p384::{
    self, Mldsa87P384PublicKey, Mldsa87P384Secret, Mldsa87P384SigningKey,
};
use crate::composite::{
    self, CompositeError, CompositePublicKey, CompositeSeed, CompositeSigningKey,
};
use crate::key::PublicKey;
use crate::wire::{FormatError, Reader, Writer};

pub const RP_ID: &str = "agent-crabs";
const MAGIC: &str = "agent-crabs-key-v1";
const ARMOR_LABEL: &str = "AGENT-CRABS PRIVATE KEY";
const SALT_ID_CONTEXT: &[u8] = b"agent-crabs salt id v1";
const SALT_CONTEXT: &[u8] = b"agent-crabs salt v1";
const KEK_CONTEXT: &[u8] = b"agent-crabs kek v1";
const WRAP_CONTEXT: &[u8] = b"agent-crabs wrap v1";
const PAYLOAD_CONTEXT: &[u8] = b"agent-crabs payload v1";

pub const SECRET_LENGTH: usize = 32;
pub(crate) const FILE_ID_LENGTH: usize = 32;
pub(crate) const SALT_SECRET_ID_LENGTH: usize = 16;
pub(crate) const SALT_NONCE_LENGTH: usize = 32;
pub(crate) const AAGUID_LENGTH: usize = 16;
const NONCE_LENGTH: usize = 24;
const TAG_LENGTH: usize = 16;
const DEK_LENGTH: usize = 32;
const WRAPPED_DEK_LENGTH: usize = DEK_LENGTH + TAG_LENGTH;
const PAYLOAD_LENGTH: usize = composite::SEED_LENGTH + TAG_LENGTH;
const MLDSA87_P384_PAYLOAD_LENGTH: usize = mldsa87_p384::SECRET_LENGTH + TAG_LENGTH;
const UNSUPPORTED_ALGORITHM: FormatError =
    FormatError("the key isn't an ssh-mldsa44-ed25519 or ssh-mldsa87-p384 key");

pub(crate) const MAXIMUM_WRAPS: usize = 16;
pub(crate) const MAXIMUM_COMMENT_LENGTH: usize = 1024;
pub(crate) const MAXIMUM_CREDENTIAL_ID_LENGTH: usize = 1024;
pub(crate) const MAXIMUM_LABEL_LENGTH: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyFileError {
    Format(FormatError),
    Randomness,
    WrongSaltSecret,
    DecryptionFailed,
    NoWrap(usize),
    TooManyWraps,
    LastWrap,
    NoSecurityKeys,
    OtherFile,
    DuplicateCredential,
    WrongRelyingParty,
    InvalidFlags,
    TooLong(&'static str),
    ControlCharacter(&'static str),
}

impl fmt::Display for KeyFileError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Format(error) => error.fmt(formatter),
            Self::Randomness => formatter.write_str("the system didn't supply random data"),
            Self::WrongSaltSecret => {
                formatter.write_str("the key was created with a different salt secret")
            }
            Self::DecryptionFailed => formatter.write_str(
                "the key can't be decrypted because the key file or the response of the security key is wrong",
            ),
            Self::NoWrap(index) => write!(
                formatter,
                "the key has no security key number {}",
                index.saturating_add(1)
            ),
            Self::TooManyWraps => write!(
                formatter,
                "a key can have at most {MAXIMUM_WRAPS} security keys"
            ),
            Self::LastWrap => {
                formatter.write_str("the last security key of a key can't be removed")
            }
            Self::NoSecurityKeys => formatter.write_str("a key needs at least one security key"),
            Self::OtherFile => {
                formatter.write_str("the response of the security key belongs to another key")
            }
            Self::DuplicateCredential => {
                formatter.write_str("the key already has this security key credential")
            }
            Self::WrongRelyingParty => write!(
                formatter,
                "the security key credential isn't for the relying party {RP_ID}"
            ),
            Self::InvalidFlags => formatter.write_str("the security key flags aren't valid"),
            Self::TooLong(field) => write!(formatter, "the {field} is too long"),
            Self::ControlCharacter(field) => {
                write!(
                    formatter,
                    "the {field} contains a control or invisible character"
                )
            }
        }
    }
}

impl std::error::Error for KeyFileError {}

impl From<FormatError> for KeyFileError {
    fn from(error: FormatError) -> Self {
        Self::Format(error)
    }
}

fn random<const N: usize>() -> Result<[u8; N], KeyFileError> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| KeyFileError::Randomness)?;
    Ok(bytes)
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC accepts keys of any length");
    for part in parts {
        mac.update(part);
    }
    Zeroizing::new(mac.finalize().into_bytes().into())
}

pub struct SaltSecret(Box<[u8; SECRET_LENGTH]>);

impl SaltSecret {
    pub fn from_bytes(bytes: &[u8; SECRET_LENGTH]) -> Self {
        let mut secret = Self(Box::new([0; SECRET_LENGTH]));
        secret.0.copy_from_slice(bytes);
        secret
    }

    pub fn generate() -> Result<Self, KeyFileError> {
        let mut secret = Self(Box::new([0; SECRET_LENGTH]));
        getrandom::fill(&mut secret.0[..]).map_err(|_| KeyFileError::Randomness)?;
        Ok(secret)
    }

    pub fn as_bytes(&self) -> &[u8; SECRET_LENGTH] {
        &self.0
    }

    pub fn id(&self) -> [u8; SALT_SECRET_ID_LENGTH] {
        let mac = hmac_sha256(&self.0[..], &[SALT_ID_CONTEXT]);
        *mac.first_chunk().expect("HMAC-SHA256 has 32 bytes")
    }

    fn salt(
        &self,
        file_id: &[u8; FILE_ID_LENGTH],
        salt_nonce: &[u8; SALT_NONCE_LENGTH],
    ) -> HmacSecretSalt {
        let mut salt = HmacSecretSalt(Box::new([0; SECRET_LENGTH]));
        salt.0
            .copy_from_slice(&hmac_sha256(&self.0[..], &[SALT_CONTEXT, file_id, salt_nonce])[..]);
        salt
    }
}

impl Drop for SaltSecret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for SaltSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SaltSecret(..)")
    }
}

pub struct HmacSecretSalt(Box<[u8; SECRET_LENGTH]>);

impl HmacSecretSalt {
    pub fn as_bytes(&self) -> &[u8; SECRET_LENGTH] {
        &self.0
    }
}

impl Drop for HmacSecretSalt {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for HmacSecretSalt {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("HmacSecretSalt(..)")
    }
}

pub struct HmacSecretOutput(Box<[u8; SECRET_LENGTH]>);

impl HmacSecretOutput {
    pub fn from_bytes(bytes: &[u8; SECRET_LENGTH]) -> Self {
        let mut output = Self(Box::new([0; SECRET_LENGTH]));
        output.0.copy_from_slice(bytes);
        output
    }
}

impl Clone for HmacSecretOutput {
    fn clone(&self) -> Self {
        Self::from_bytes(&self.0)
    }
}

impl Drop for HmacSecretOutput {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for HmacSecretOutput {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("HmacSecretOutput(..)")
    }
}

pub struct Dek {
    key: Box<[u8; DEK_LENGTH]>,
    file_id: [u8; FILE_ID_LENGTH],
}

impl Dek {
    fn empty(file_id: &[u8; FILE_ID_LENGTH]) -> Self {
        Self {
            key: Box::new([0; DEK_LENGTH]),
            file_id: *file_id,
        }
    }

    fn generate(file_id: &[u8; FILE_ID_LENGTH]) -> Result<Self, KeyFileError> {
        let mut dek = Self::empty(file_id);
        getrandom::fill(&mut dek.key[..]).map_err(|_| KeyFileError::Randomness)?;
        Ok(dek)
    }

    fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new_from_slice(&self.key[..]).expect("the DEK has the key length")
    }
}

impl Drop for Dek {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl fmt::Debug for Dek {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Dek(..)")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WrapFlags(u8);

impl WrapFlags {
    const UV_REQUIRED: u8 = 1;
    const CRED_PROTECT_PIN: u8 = 2;
    const KNOWN: u8 = Self::UV_REQUIRED | Self::CRED_PROTECT_PIN;

    pub const fn new(uv_required: bool, cred_protect_pin: bool) -> Self {
        let mut flags = 0;
        if uv_required {
            flags |= Self::UV_REQUIRED;
        }
        if cred_protect_pin {
            flags |= Self::CRED_PROTECT_PIN;
        }
        Self(flags)
    }

    pub(crate) const fn uv_required(self) -> bool {
        self.0 & Self::UV_REQUIRED != 0
    }

    pub(crate) const fn cred_protect_pin(self) -> bool {
        self.0 & Self::CRED_PROTECT_PIN != 0
    }

    const fn is_valid(self) -> bool {
        self.0 & !Self::KNOWN == 0 && (self.uv_required() || !self.cred_protect_pin())
    }

    fn from_byte(byte: u8) -> Result<Self, KeyFileError> {
        let flags = Self(byte);
        if flags.is_valid() {
            Ok(flags)
        } else {
            Err(KeyFileError::InvalidFlags)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credential {
    pub rp_id: Box<str>,
    pub credential_id: Box<[u8]>,
    pub flags: WrapFlags,
    pub aaguid: [u8; AAGUID_LENGTH],
    pub label: Box<str>,
}

impl Credential {
    pub fn check(&self) -> Result<(), KeyFileError> {
        check_fields(&self.rp_id, &self.credential_id, &self.label)?;
        if self.flags.is_valid() {
            Ok(())
        } else {
            Err(KeyFileError::InvalidFlags)
        }
    }
}

fn check_fields(rp_id: &str, credential_id: &[u8], label: &str) -> Result<(), KeyFileError> {
    if rp_id != RP_ID {
        return Err(KeyFileError::WrongRelyingParty);
    }
    check_length(
        credential_id.len(),
        MAXIMUM_CREDENTIAL_ID_LENGTH,
        "credential ID",
    )?;
    check_text(label, MAXIMUM_LABEL_LENGTH, "security key label")
}

const HIDDEN_CHARACTERS: [(char, char); 10] = [
    ('\u{00ad}', '\u{00ad}'),
    ('\u{061c}', '\u{061c}'),
    ('\u{180e}', '\u{180e}'),
    ('\u{200b}', '\u{200f}'),
    ('\u{202a}', '\u{202e}'),
    ('\u{2060}', '\u{206f}'),
    ('\u{feff}', '\u{feff}'),
    ('\u{fff9}', '\u{fffb}'),
    ('\u{e0001}', '\u{e0001}'),
    ('\u{e0020}', '\u{e007f}'),
];

pub(crate) fn is_hidden(character: char) -> bool {
    character.is_control()
        || HIDDEN_CHARACTERS
            .iter()
            .any(|(first, last)| (*first..=*last).contains(&character))
}

pub(crate) fn check_comment(comment: &str) -> Result<(), KeyFileError> {
    check_text(comment, MAXIMUM_COMMENT_LENGTH, "comment")
}

fn check_text(text: &str, maximum: usize, field: &'static str) -> Result<(), KeyFileError> {
    check_length(text.len(), maximum, field)?;
    if text.chars().any(is_hidden) {
        return Err(KeyFileError::ControlCharacter(field));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wrap {
    pub credential: Credential,
    salt_nonce: [u8; SALT_NONCE_LENGTH],
    nonce: [u8; NONCE_LENGTH],
    wrapped_dek: [u8; WRAPPED_DEK_LENGTH],
}

#[derive(Debug)]
pub struct PendingWrap {
    file_id: [u8; FILE_ID_LENGTH],
    salt_nonce: [u8; SALT_NONCE_LENGTH],
    pub salt: HmacSecretSalt,
}

impl Wrap {
    fn associated_data<P: AsRef<[u8]> + ?Sized>(
        file_id: &[u8; FILE_ID_LENGTH],
        public_key: &P,
        credential: &Credential,
        salt_nonce: &[u8; SALT_NONCE_LENGTH],
        nonce: &[u8; NONCE_LENGTH],
    ) -> Vec<u8> {
        let mut data = Vec::new();
        data.put_bytes(WRAP_CONTEXT);
        data.put_bytes(file_id);
        data.put_bytes(public_key.as_ref());
        data.put_str(&credential.rp_id);
        data.put_string(&credential.credential_id);
        data.put_string(salt_nonce);
        data.put_u8(credential.flags.0);
        data.put_string(&credential.aaguid);
        data.put_str(&credential.label);
        data.put_string(nonce);
        data
    }

    fn write(&self, output: &mut Vec<u8>) {
        output.put_str(&self.credential.rp_id);
        output.put_string(&self.credential.credential_id);
        output.put_string(&self.salt_nonce);
        output.put_u8(self.credential.flags.0);
        output.put_string(&self.credential.aaguid);
        output.put_str(&self.credential.label);
        output.put_string(&self.nonce);
        output.put_string(&self.wrapped_dek);
    }

    fn read(reader: &mut Reader<'_>) -> Result<Self, KeyFileError> {
        let rp_id = reader.str()?;
        let credential_id = reader.string()?;
        let salt_nonce = *reader.fixed_string()?;
        let flags = WrapFlags::from_byte(reader.u8()?)?;
        let aaguid = *reader.fixed_string()?;
        let label = reader.str()?;
        check_fields(rp_id, credential_id, label)?;
        let credential = Credential {
            rp_id: rp_id.into(),
            credential_id: credential_id.into(),
            flags,
            aaguid,
            label: label.into(),
        };
        Ok(Self {
            credential,
            salt_nonce,
            nonce: *reader.fixed_string()?,
            wrapped_dek: *reader.fixed_string()?,
        })
    }
}

fn check_length(length: usize, maximum: usize, field: &'static str) -> Result<(), KeyFileError> {
    if length <= maximum {
        Ok(())
    } else {
        Err(KeyFileError::TooLong(field))
    }
}

fn kek(
    output: &HmacSecretOutput,
    file_id: &[u8; FILE_ID_LENGTH],
    credential_id: &[u8],
) -> XChaCha20Poly1305 {
    let mut kek = Zeroizing::new([0; DEK_LENGTH]);
    Hkdf::<Sha256>::new(Some(file_id), &output.0[..])
        .expand_multi_info(&[KEK_CONTEXT, credential_id], &mut kek[..])
        .expect("HKDF can expand 32 bytes");
    XChaCha20Poly1305::new_from_slice(&kek[..]).expect("the KEK has the key length")
}

mod sealed {
    pub trait Sealed {}
}

pub trait CompositeAlgorithm: sealed::Sealed {
    const ALGORITHM: &'static str;
    const COMPOSITE_SECRET_LENGTH: usize;
    const WRONG_ALGORITHM: FormatError;
    type PublicKey: Clone + PartialEq + Eq + fmt::Debug + AsRef<[u8]>;
    type Secret;
    type SecretBytes: AsRef<[u8]> + AsMut<[u8]> + Zeroize;
    type SigningKey;
    type Payload: Copy
        + PartialEq
        + Eq
        + fmt::Debug
        + AsRef<[u8]>
        + AsMut<[u8]>
        + for<'a> TryFrom<&'a [u8]>;

    fn empty_payload() -> Self::Payload;
    fn empty_secret() -> Self::SecretBytes;
    fn secret_array(secret: &Self::Secret) -> &Self::SecretBytes;
    fn sign(signing_key: &Self::SigningKey, message: &[u8]) -> Result<Box<[u8]>, CompositeError>;
    fn ssh_public_key(public_key: &Self::PublicKey) -> PublicKey;
    fn from_ssh_public_key(public_key: PublicKey) -> Option<Self::PublicKey>;
    fn secret_from_bytes(bytes: &[u8]) -> Result<Self::Secret, KeyFileError>;
    fn signing_key(secret: &Self::Secret) -> Self::SigningKey;
    fn signing_public_key(signing_key: &Self::SigningKey) -> Self::PublicKey;
}

pub trait AlgorithmSecret: sealed::Sealed {
    type Algorithm: CompositeAlgorithm<Secret = Self>;

    fn secret_bytes(&self) -> &[u8];
    fn secret_public_key(&self) -> <Self::Algorithm as CompositeAlgorithm>::PublicKey;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mldsa44Ed25519Algorithm;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mldsa87P384Algorithm;

impl sealed::Sealed for Mldsa44Ed25519Algorithm {}
impl sealed::Sealed for Mldsa87P384Algorithm {}
impl sealed::Sealed for CompositeSeed {}
impl sealed::Sealed for Mldsa87P384Secret {}

impl CompositeAlgorithm for Mldsa44Ed25519Algorithm {
    const ALGORITHM: &'static str = composite::ALGORITHM;
    const COMPOSITE_SECRET_LENGTH: usize = composite::SEED_LENGTH;
    const WRONG_ALGORITHM: FormatError = FormatError("the key isn't an ssh-mldsa44-ed25519 key");
    type PublicKey = CompositePublicKey;
    type Secret = CompositeSeed;
    type SecretBytes = [u8; composite::SEED_LENGTH];
    type SigningKey = CompositeSigningKey;
    type Payload = [u8; PAYLOAD_LENGTH];

    fn empty_payload() -> Self::Payload {
        [0; PAYLOAD_LENGTH]
    }

    fn empty_secret() -> Self::SecretBytes {
        [0; composite::SEED_LENGTH]
    }

    fn secret_array(secret: &Self::Secret) -> &Self::SecretBytes {
        secret.as_bytes()
    }

    fn sign(signing_key: &Self::SigningKey, message: &[u8]) -> Result<Box<[u8]>, CompositeError> {
        signing_key
            .sign(message)
            .map(|signature| -> Box<[u8]> { signature })
    }

    fn ssh_public_key(public_key: &Self::PublicKey) -> PublicKey {
        PublicKey::MlDsa44Ed25519(public_key.clone())
    }

    fn from_ssh_public_key(public_key: PublicKey) -> Option<Self::PublicKey> {
        match public_key {
            PublicKey::MlDsa44Ed25519(key) => Some(key),
            _ => None,
        }
    }

    fn secret_from_bytes(bytes: &[u8]) -> Result<Self::Secret, KeyFileError> {
        bytes
            .try_into()
            .map(CompositeSeed::from_bytes)
            .map_err(|_| KeyFileError::DecryptionFailed)
    }

    fn signing_key(secret: &Self::Secret) -> Self::SigningKey {
        secret.signing_key()
    }

    fn signing_public_key(signing_key: &Self::SigningKey) -> Self::PublicKey {
        signing_key.public_key()
    }
}

impl AlgorithmSecret for CompositeSeed {
    type Algorithm = Mldsa44Ed25519Algorithm;

    fn secret_bytes(&self) -> &[u8] {
        self.as_bytes()
    }

    fn secret_public_key(&self) -> CompositePublicKey {
        self.public_key()
    }
}

impl CompositeAlgorithm for Mldsa87P384Algorithm {
    const ALGORITHM: &'static str = mldsa87_p384::ALGORITHM;
    const COMPOSITE_SECRET_LENGTH: usize = mldsa87_p384::SECRET_LENGTH;
    const WRONG_ALGORITHM: FormatError = FormatError("the key isn't an ssh-mldsa87-p384 key");
    type PublicKey = Mldsa87P384PublicKey;
    type Secret = Mldsa87P384Secret;
    type SecretBytes = [u8; mldsa87_p384::SECRET_LENGTH];
    type SigningKey = Mldsa87P384SigningKey;
    type Payload = [u8; MLDSA87_P384_PAYLOAD_LENGTH];

    fn empty_payload() -> Self::Payload {
        [0; MLDSA87_P384_PAYLOAD_LENGTH]
    }

    fn empty_secret() -> Self::SecretBytes {
        [0; mldsa87_p384::SECRET_LENGTH]
    }

    fn secret_array(secret: &Self::Secret) -> &Self::SecretBytes {
        secret.as_bytes()
    }

    fn sign(signing_key: &Self::SigningKey, message: &[u8]) -> Result<Box<[u8]>, CompositeError> {
        signing_key.sign(message)
    }

    fn ssh_public_key(public_key: &Self::PublicKey) -> PublicKey {
        PublicKey::MlDsa87P384(public_key.clone())
    }

    fn from_ssh_public_key(public_key: PublicKey) -> Option<Self::PublicKey> {
        match public_key {
            PublicKey::MlDsa87P384(key) => Some(key),
            _ => None,
        }
    }

    fn secret_from_bytes(bytes: &[u8]) -> Result<Self::Secret, KeyFileError> {
        let bytes = bytes
            .try_into()
            .map_err(|_| KeyFileError::DecryptionFailed)?;
        Mldsa87P384Secret::from_bytes(bytes).map_err(|_| KeyFileError::DecryptionFailed)
    }

    fn signing_key(secret: &Self::Secret) -> Self::SigningKey {
        secret.signing_key()
    }

    fn signing_public_key(signing_key: &Self::SigningKey) -> Self::PublicKey {
        signing_key.public_key()
    }
}

impl AlgorithmSecret for Mldsa87P384Secret {
    type Algorithm = Mldsa87P384Algorithm;

    fn secret_bytes(&self) -> &[u8] {
        self.as_bytes()
    }

    fn secret_public_key(&self) -> Mldsa87P384PublicKey {
        self.public_key()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyFileOf<K: CompositeAlgorithm> {
    public_key: K::PublicKey,
    comment: Box<str>,
    file_id: [u8; FILE_ID_LENGTH],
    salt_secret_id: [u8; SALT_SECRET_ID_LENGTH],
    wraps: Vec<Wrap>,
    payload_nonce: [u8; NONCE_LENGTH],
    payload: K::Payload,
}

pub type KeyFile = KeyFileOf<Mldsa44Ed25519Algorithm>;
pub type Mldsa87P384KeyFile = KeyFileOf<Mldsa87P384Algorithm>;

impl<K: CompositeAlgorithm> KeyFileOf<K> {
    pub const fn public_key(&self) -> &K::PublicKey {
        &self.public_key
    }

    pub fn ssh_public_key(&self) -> PublicKey {
        K::ssh_public_key(&self.public_key)
    }

    pub fn comment(&self) -> &str {
        &self.comment
    }

    pub fn wraps(&self) -> &[Wrap] {
        &self.wraps
    }

    pub const fn salt_secret_id(&self) -> &[u8; SALT_SECRET_ID_LENGTH] {
        &self.salt_secret_id
    }

    fn payload_associated_data(&self) -> Vec<u8> {
        let mut data = Vec::new();
        data.put_bytes(PAYLOAD_CONTEXT);
        data.put_bytes(&self.file_id);
        data.put_bytes(&self.salt_secret_id);
        data.put_bytes(self.public_key.as_ref());
        data.put_str(&self.comment);
        data
    }

    fn check_salt_secret(&self, salt_secret: &SaltSecret) -> Result<(), KeyFileError> {
        if salt_secret.id() == self.salt_secret_id {
            Ok(())
        } else {
            Err(KeyFileError::WrongSaltSecret)
        }
    }

    pub fn salt(
        &self,
        salt_secret: &SaltSecret,
        index: usize,
    ) -> Result<HmacSecretSalt, KeyFileError> {
        self.check_salt_secret(salt_secret)?;
        let wrap = self.wraps.get(index).ok_or(KeyFileError::NoWrap(index))?;
        Ok(salt_secret.salt(&self.file_id, &wrap.salt_nonce))
    }

    pub fn prepare_wrap(&self, salt_secret: &SaltSecret) -> Result<PendingWrap, KeyFileError> {
        self.check_salt_secret(salt_secret)?;
        if self.wraps.len() >= MAXIMUM_WRAPS {
            return Err(KeyFileError::TooManyWraps);
        }
        prepare_wrap(salt_secret, &self.file_id)
    }

    pub fn unwrap_dek(&self, index: usize, output: &HmacSecretOutput) -> Result<Dek, KeyFileError> {
        let wrap = self.wraps.get(index).ok_or(KeyFileError::NoWrap(index))?;
        let associated_data = Wrap::associated_data(
            &self.file_id,
            &self.public_key,
            &wrap.credential,
            &wrap.salt_nonce,
            &wrap.nonce,
        );
        let (ciphertext, tag) = wrap.wrapped_dek.split_at(DEK_LENGTH);
        let mut dek = Dek::empty(&self.file_id);
        dek.key.copy_from_slice(ciphertext);
        kek(output, &self.file_id, &wrap.credential.credential_id)
            .decrypt_inout_detached(
                &XNonce::from(wrap.nonce),
                &associated_data,
                (&mut dek.key[..]).into(),
                &Tag::try_from(tag).expect("the wrapped DEK has a tag"),
            )
            .map_err(|_| KeyFileError::DecryptionFailed)?;
        Ok(dek)
    }

    fn open_payload(&self, dek: &Dek) -> Result<Zeroizing<Vec<u8>>, KeyFileError> {
        if dek.file_id != self.file_id {
            return Err(KeyFileError::OtherFile);
        }
        let (ciphertext, tag) = self.payload.as_ref().split_at(K::COMPOSITE_SECRET_LENGTH);
        let mut secret = Zeroizing::new(ciphertext.to_vec());
        dek.cipher()
            .decrypt_inout_detached(
                &XNonce::from(self.payload_nonce),
                &self.payload_associated_data(),
                (&mut secret[..]).into(),
                &Tag::try_from(tag).expect("the payload has a tag"),
            )
            .map_err(|_| KeyFileError::DecryptionFailed)?;
        Ok(secret)
    }

    fn checked_signing_key(&self, secret: &K::Secret) -> Result<K::SigningKey, KeyFileError> {
        let signing_key = K::signing_key(secret);
        if K::signing_public_key(&signing_key) == self.public_key {
            Ok(signing_key)
        } else {
            Err(KeyFileError::DecryptionFailed)
        }
    }

    pub(crate) fn decrypt_seed(&self, dek: &Dek) -> Result<K::Secret, KeyFileError> {
        let opened = self.open_payload(dek)?;
        let secret = K::secret_from_bytes(&opened)?;
        self.checked_signing_key(&secret)?;
        Ok(secret)
    }

    pub fn check_wrap(&self, index: usize, output: &HmacSecretOutput) -> Result<(), KeyFileError> {
        self.open_payload(&self.unwrap_dek(index, output)?)
            .map(drop)
    }

    pub fn decrypt(
        &self,
        index: usize,
        output: &HmacSecretOutput,
    ) -> Result<K::Secret, KeyFileError> {
        self.decrypt_seed(&self.unwrap_dek(index, output)?)
    }

    pub fn decrypt_signing_key(
        &self,
        index: usize,
        output: &HmacSecretOutput,
    ) -> Result<K::SigningKey, KeyFileError> {
        let opened = self.open_payload(&self.unwrap_dek(index, output)?)?;
        self.checked_signing_key(&K::secret_from_bytes(&opened)?)
    }

    pub(crate) fn decrypt_seed_and_key(
        &self,
        index: usize,
        output: &HmacSecretOutput,
    ) -> Result<(K::Secret, K::SigningKey), KeyFileError> {
        let opened = self.open_payload(&self.unwrap_dek(index, output)?)?;
        let secret = K::secret_from_bytes(&opened)?;
        let signing_key = self.checked_signing_key(&secret)?;
        Ok((secret, signing_key))
    }

    pub fn signing_key_from_seed(
        &self,
        secret: &K::SecretBytes,
    ) -> Result<K::SigningKey, KeyFileError> {
        self.checked_signing_key(&K::secret_from_bytes(secret.as_ref())?)
    }

    pub(crate) fn add_wrap(
        &mut self,
        dek: &Dek,
        credential: Credential,
        pending: PendingWrap,
        output: &HmacSecretOutput,
    ) -> Result<(), KeyFileError> {
        let PendingWrap {
            file_id,
            salt_nonce,
            salt,
        } = pending;
        drop(salt);
        if self.wraps.len() >= MAXIMUM_WRAPS {
            return Err(KeyFileError::TooManyWraps);
        }
        if file_id != self.file_id {
            return Err(KeyFileError::OtherFile);
        }
        self.open_payload(dek)?;
        credential.check()?;
        if self
            .wraps
            .iter()
            .any(|wrap| wrap.credential.credential_id == credential.credential_id)
        {
            return Err(KeyFileError::DuplicateCredential);
        }
        let nonce = random()?;
        let associated_data = Wrap::associated_data(
            &self.file_id,
            &self.public_key,
            &credential,
            &salt_nonce,
            &nonce,
        );
        let mut wrapped_dek = [0; WRAPPED_DEK_LENGTH];
        let (ciphertext, tag) = wrapped_dek.split_at_mut(DEK_LENGTH);
        ciphertext.copy_from_slice(&dek.key[..]);
        let computed_tag = kek(output, &self.file_id, &credential.credential_id)
            .encrypt_inout_detached(&XNonce::from(nonce), &associated_data, ciphertext.into())
            .expect("XChaCha20-Poly1305 encrypts a DEK");
        tag.copy_from_slice(&computed_tag);
        self.wraps.push(Wrap {
            credential,
            salt_nonce,
            nonce,
            wrapped_dek,
        });
        Ok(())
    }

    pub(crate) fn remove_wrap(&mut self, index: usize) -> Result<Wrap, KeyFileError> {
        if index >= self.wraps.len() {
            return Err(KeyFileError::NoWrap(index));
        }
        if self.wraps.len() == 1 {
            return Err(KeyFileError::LastWrap);
        }
        Ok(self.wraps.remove(index))
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut body = Vec::new();
        body.put_str(MAGIC);
        body.put_string(&self.ssh_public_key().to_blob());
        body.put_str(&self.comment);
        body.put_string(&self.file_id);
        body.put_string(&self.salt_secret_id);
        body.put_u32(u32::try_from(self.wraps.len()).expect("a key has at most 16 wraps"));
        for wrap in &self.wraps {
            wrap.write(&mut body);
        }
        body.put_string(&self.payload_nonce);
        body.put_string(self.payload.as_ref());
        body
    }

    pub fn to_armored(&self) -> String {
        armor::encode(&self.encode(), ARMOR_LABEL)
    }

    pub fn decode(body: &[u8]) -> Result<Self, KeyFileError> {
        let mut reader = Reader::new(body);
        if reader.str()? != MAGIC {
            return Err(FormatError("the file isn't an agent-crabs key").into());
        }
        let Some(public_key) = K::from_ssh_public_key(PublicKey::from_blob(reader.string()?)?)
        else {
            return Err(K::WRONG_ALGORITHM.into());
        };
        let comment = reader.str()?;
        check_text(comment, MAXIMUM_COMMENT_LENGTH, "comment")?;
        let file_id = *reader.fixed_string()?;
        let salt_secret_id = *reader.fixed_string()?;
        let count = usize::try_from(reader.u32()?).map_err(|_| KeyFileError::TooManyWraps)?;
        if count == 0 {
            return Err(FormatError("the key has no security keys").into());
        }
        if count > MAXIMUM_WRAPS {
            return Err(KeyFileError::TooManyWraps);
        }
        let mut wraps: Vec<Wrap> = Vec::with_capacity(count);
        for _ in 0..count {
            let wrap = Wrap::read(&mut reader)?;
            if wraps
                .iter()
                .any(|existing| existing.credential.credential_id == wrap.credential.credential_id)
            {
                return Err(KeyFileError::DuplicateCredential);
            }
            wraps.push(wrap);
        }
        let payload_nonce = *reader.fixed_string()?;
        let payload = reader.sized_string()?;
        reader.finish()?;
        Ok(Self {
            public_key,
            comment: comment.into(),
            file_id,
            salt_secret_id,
            wraps,
            payload_nonce,
            payload,
        })
    }

    pub fn from_armored(text: &str) -> Result<Self, KeyFileError> {
        Self::decode(&armor::decode(text, ARMOR_LABEL)?)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnyKeyFile {
    MlDsa44Ed25519(KeyFile),
    MlDsa87P384(Mldsa87P384KeyFile),
}

impl AnyKeyFile {
    fn algorithm(body: &[u8]) -> Option<&str> {
        let mut reader = Reader::new(body);
        reader.str().ok()?;
        Reader::new(reader.string().ok()?).str().ok()
    }

    pub fn decode(body: &[u8]) -> Result<Self, KeyFileError> {
        match Self::algorithm(body) {
            Some(Mldsa87P384Algorithm::ALGORITHM) => {
                Mldsa87P384KeyFile::decode(body).map(Self::MlDsa87P384)
            }
            Some(Mldsa44Ed25519Algorithm::ALGORITHM) | None => {
                KeyFile::decode(body).map(Self::MlDsa44Ed25519)
            }
            Some(_) => Err(UNSUPPORTED_ALGORITHM.into()),
        }
    }

    pub fn from_armored(text: &str) -> Result<Self, KeyFileError> {
        Self::decode(&armor::decode(text, ARMOR_LABEL)?)
    }

    pub fn ssh_public_key(&self) -> PublicKey {
        match self {
            Self::MlDsa44Ed25519(file) => file.ssh_public_key(),
            Self::MlDsa87P384(file) => file.ssh_public_key(),
        }
    }

    pub fn comment(&self) -> &str {
        match self {
            Self::MlDsa44Ed25519(file) => file.comment(),
            Self::MlDsa87P384(file) => file.comment(),
        }
    }

    pub fn wraps(&self) -> &[Wrap] {
        match self {
            Self::MlDsa44Ed25519(file) => file.wraps(),
            Self::MlDsa87P384(file) => file.wraps(),
        }
    }

    pub fn salt_secret_id(&self) -> &[u8; SALT_SECRET_ID_LENGTH] {
        match self {
            Self::MlDsa44Ed25519(file) => file.salt_secret_id(),
            Self::MlDsa87P384(file) => file.salt_secret_id(),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::MlDsa44Ed25519(file) => file.encode(),
            Self::MlDsa87P384(file) => file.encode(),
        }
    }

    pub fn to_armored(&self) -> String {
        armor::encode(&self.encode(), ARMOR_LABEL)
    }

    pub(crate) fn remove_wrap(&mut self, index: usize) -> Result<Wrap, KeyFileError> {
        match self {
            Self::MlDsa44Ed25519(file) => file.remove_wrap(index),
            Self::MlDsa87P384(file) => file.remove_wrap(index),
        }
    }
}

impl From<KeyFile> for AnyKeyFile {
    fn from(file: KeyFile) -> Self {
        Self::MlDsa44Ed25519(file)
    }
}

impl From<Mldsa87P384KeyFile> for AnyKeyFile {
    fn from(file: Mldsa87P384KeyFile) -> Self {
        Self::MlDsa87P384(file)
    }
}

fn prepare_wrap(
    salt_secret: &SaltSecret,
    file_id: &[u8; FILE_ID_LENGTH],
) -> Result<PendingWrap, KeyFileError> {
    let salt_nonce = random()?;
    Ok(PendingWrap {
        file_id: *file_id,
        salt_nonce,
        salt: salt_secret.salt(file_id, &salt_nonce),
    })
}

pub struct NewKeyFile {
    file_id: [u8; FILE_ID_LENGTH],
    salt_secret_id: [u8; SALT_SECRET_ID_LENGTH],
    dek: Dek,
}

impl NewKeyFile {
    pub fn new(salt_secret: &SaltSecret) -> Result<Self, KeyFileError> {
        let file_id = random()?;
        Ok(Self {
            file_id,
            salt_secret_id: salt_secret.id(),
            dek: Dek::generate(&file_id)?,
        })
    }

    pub fn prepare_wrap(&self, salt_secret: &SaltSecret) -> Result<PendingWrap, KeyFileError> {
        if salt_secret.id() != self.salt_secret_id {
            return Err(KeyFileError::WrongSaltSecret);
        }
        prepare_wrap(salt_secret, &self.file_id)
    }

    pub fn finish<S: AlgorithmSecret>(
        self,
        secret: &S,
        comment: &str,
        wraps: Vec<(Credential, PendingWrap, HmacSecretOutput)>,
    ) -> Result<KeyFileOf<S::Algorithm>, KeyFileError> {
        check_text(comment, MAXIMUM_COMMENT_LENGTH, "comment")?;
        if wraps.is_empty() {
            return Err(KeyFileError::NoSecurityKeys);
        }
        if wraps.len() > MAXIMUM_WRAPS {
            return Err(KeyFileError::TooManyWraps);
        }
        let mut file = KeyFileOf::<S::Algorithm> {
            public_key: secret.secret_public_key(),
            comment: comment.into(),
            file_id: self.file_id,
            salt_secret_id: self.salt_secret_id,
            wraps: Vec::with_capacity(wraps.len()),
            payload_nonce: random()?,
            payload: S::Algorithm::empty_payload(),
        };
        let associated_data = file.payload_associated_data();
        let (ciphertext, tag) = file
            .payload
            .as_mut()
            .split_at_mut(<S::Algorithm as CompositeAlgorithm>::COMPOSITE_SECRET_LENGTH);
        ciphertext.copy_from_slice(secret.secret_bytes());
        let computed_tag = self
            .dek
            .cipher()
            .encrypt_inout_detached(
                &XNonce::from(file.payload_nonce),
                &associated_data,
                ciphertext.into(),
            )
            .expect("XChaCha20-Poly1305 encrypts a secret");
        tag.copy_from_slice(&computed_tag);
        for (credential, pending, output) in wraps {
            file.add_wrap(&self.dek, credential, pending, &output)?;
        }
        Ok(file)
    }
}

impl fmt::Debug for NewKeyFile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("NewKeyFile(..)")
    }
}

#[cfg(test)]
pub(crate) trait HmacSecret {
    type Error;

    fn hmac_secret(
        &mut self,
        credential: &Credential,
        salt: &HmacSecretSalt,
    ) -> Result<HmacSecretOutput, Self::Error>;
}

#[cfg(test)]
mod tests {
    use super::*;

    struct SoftDevice {
        secret: [u8; 32],
    }

    impl HmacSecret for SoftDevice {
        type Error = ();

        fn hmac_secret(
            &mut self,
            _credential: &Credential,
            salt: &HmacSecretSalt,
        ) -> Result<HmacSecretOutput, ()> {
            let output = hmac_sha256(&self.secret, &[salt.as_bytes()]);
            Ok(HmacSecretOutput::from_bytes(&output))
        }
    }

    fn credential(id: &[u8]) -> Credential {
        Credential {
            rp_id: RP_ID.into(),
            credential_id: id.into(),
            flags: WrapFlags::new(true, true),
            aaguid: [1; AAGUID_LENGTH],
            label: "Test Key".into(),
        }
    }

    fn make_file(
        salt_secret: &SaltSecret,
        devices: &mut [(SoftDevice, Credential)],
    ) -> (CompositeSeed, KeyFile) {
        let seed = CompositeSeed::generate().unwrap();
        let new = NewKeyFile::new(salt_secret).unwrap();
        let mut wraps = Vec::new();
        for (device, credential) in devices.iter_mut() {
            let pending = new.prepare_wrap(salt_secret).unwrap();
            let output = device.hmac_secret(credential, &pending.salt).unwrap();
            wraps.push((credential.clone(), pending, output));
        }
        let file = new.finish(&seed, "user@host", wraps).unwrap();
        (seed, file)
    }

    fn decrypt_with(
        file: &KeyFile,
        salt_secret: &SaltSecret,
        index: usize,
        device: &mut SoftDevice,
    ) -> Result<CompositeSeed, KeyFileError> {
        let salt = file.salt(salt_secret, index)?;
        let output = device
            .hmac_secret(&file.wraps()[index].credential, &salt)
            .unwrap();
        file.decrypt(index, &output)
    }

    fn two_devices() -> Vec<(SoftDevice, Credential)> {
        vec![
            (SoftDevice { secret: [1; 32] }, credential(b"first")),
            (SoftDevice { secret: [2; 32] }, credential(b"second")),
        ]
    }

    fn unlock(
        file: &KeyFile,
        salt_secret: &SaltSecret,
        device: &mut (SoftDevice, Credential),
    ) -> (Dek, HmacSecretOutput) {
        let salt = file.salt(salt_secret, 0).unwrap();
        let output = device.0.hmac_secret(&device.1, &salt).unwrap();
        (file.unwrap_dek(0, &output).unwrap(), output)
    }

    fn make_mldsa87_p384_file(
        salt_secret: &SaltSecret,
        devices: &mut [(SoftDevice, Credential)],
    ) -> (Mldsa87P384Secret, Mldsa87P384KeyFile) {
        let secret = Mldsa87P384Secret::generate().unwrap();
        let new = NewKeyFile::new(salt_secret).unwrap();
        let mut wraps = Vec::new();
        for (device, credential) in devices.iter_mut() {
            let pending = new.prepare_wrap(salt_secret).unwrap();
            let output = device.hmac_secret(credential, &pending.salt).unwrap();
            wraps.push((credential.clone(), pending, output));
        }
        let file = new.finish(&secret, "user@host", wraps).unwrap();
        (secret, file)
    }

    #[test]
    fn mldsa87_p384_files_decrypt_and_sign() {
        let salt_secret = SaltSecret::generate().unwrap();
        let mut devices = two_devices();
        let (secret, file) = make_mldsa87_p384_file(&salt_secret, &mut devices);
        assert_eq!(file.payload.len(), mldsa87_p384::SECRET_LENGTH + TAG_LENGTH);
        assert_eq!(
            file.ssh_public_key(),
            PublicKey::MlDsa87P384(secret.public_key())
        );
        let decoded = Mldsa87P384KeyFile::decode(&file.encode()).unwrap();
        assert_eq!(decoded, file);
        for (index, device) in devices.iter_mut().enumerate() {
            let salt = file.salt(&salt_secret, index).unwrap();
            let output = device.0.hmac_secret(&device.1, &salt).unwrap();
            let decrypted = decoded.decrypt(index, &output).unwrap();
            assert_eq!(decrypted.as_bytes(), secret.as_bytes());
            let (_, signing_key) = decoded.decrypt_seed_and_key(index, &output).unwrap();
            let signature = signing_key.sign(b"message").unwrap();
            secret.public_key().verify(b"message", &signature).unwrap();
        }
        let salt = file.salt(&salt_secret, 0).unwrap();
        let first = devices[0].1.clone();
        let wrong = devices[1].0.hmac_secret(&first, &salt).unwrap();
        assert_eq!(
            file.decrypt_signing_key(0, &wrong).err(),
            Some(KeyFileError::DecryptionFailed)
        );
        let right = devices[0].0.hmac_secret(&first, &salt).unwrap();
        file.check_wrap(0, &right).unwrap();
    }

    #[test]
    fn mldsa87_p384_secrets_are_checked_against_the_public_key() {
        let salt_secret = SaltSecret::generate().unwrap();
        let (secret, file) = make_mldsa87_p384_file(&salt_secret, &mut two_devices());
        file.signing_key_from_seed(secret.as_bytes()).unwrap();
        let other = Mldsa87P384Secret::generate().unwrap();
        assert_eq!(
            file.signing_key_from_seed(other.as_bytes()).err(),
            Some(KeyFileError::DecryptionFailed)
        );
        let mut invalid = *secret.as_bytes();
        invalid[mldsa87_p384::MLDSA87_SEED_LENGTH..].fill(0);
        assert_eq!(
            file.signing_key_from_seed(&invalid).err(),
            Some(KeyFileError::DecryptionFailed)
        );
    }

    #[test]
    fn each_kind_of_key_file_needs_its_own_algorithm() {
        let salt_secret = SaltSecret::generate().unwrap();
        let (_, mldsa44) = make_file(&salt_secret, &mut two_devices());
        let (_, mldsa87) = make_mldsa87_p384_file(&salt_secret, &mut two_devices());
        assert_eq!(
            KeyFile::decode(&mldsa87.encode()).err(),
            Some(KeyFileError::Format(
                Mldsa44Ed25519Algorithm::WRONG_ALGORITHM
            ))
        );
        assert_eq!(
            Mldsa87P384KeyFile::decode(&mldsa44.encode()).err(),
            Some(KeyFileError::Format(Mldsa87P384Algorithm::WRONG_ALGORITHM))
        );
        assert_eq!(
            AnyKeyFile::from_armored(&mldsa44.to_armored()),
            Ok(AnyKeyFile::MlDsa44Ed25519(mldsa44.clone()))
        );
        let any = AnyKeyFile::from_armored(&mldsa87.to_armored()).unwrap();
        assert_eq!(any, AnyKeyFile::MlDsa87P384(mldsa87.clone()));
        assert_eq!(any.ssh_public_key(), mldsa87.ssh_public_key());
        assert_eq!(any.comment(), "user@host");
        assert_eq!(any.wraps().len(), 2);
        assert_eq!(any.salt_secret_id(), &salt_secret.id());
        assert_eq!(any.to_armored(), mldsa87.to_armored());
        assert_eq!(AnyKeyFile::from(mldsa87.clone()), any);
        assert!(AnyKeyFile::decode(b"not a key file").is_err());
        let mut other_algorithm = Vec::new();
        other_algorithm.put_str(MAGIC);
        other_algorithm.put_string(&PublicKey::Ed25519([1; 32]).to_blob());
        assert_eq!(
            AnyKeyFile::decode(&other_algorithm).err(),
            Some(KeyFileError::Format(UNSUPPORTED_ALGORITHM))
        );

        let mut short_payload = mldsa87.encode();
        let payload_length = mldsa87.payload.len();
        let length_offset = short_payload.len() - payload_length - size_of::<u32>();
        short_payload[length_offset..length_offset + size_of::<u32>()]
            .copy_from_slice(&u32::try_from(payload_length - 1).unwrap().to_be_bytes());
        short_payload.pop();
        assert_eq!(
            Mldsa87P384KeyFile::decode(&short_payload).err(),
            Some(KeyFileError::Format(FormatError(
                "a string has the wrong length"
            )))
        );
    }

    #[test]
    fn mldsa87_p384_files_take_more_security_keys() {
        let salt_secret = SaltSecret::generate().unwrap();
        let mut devices = two_devices();
        let (secret, mut file) = make_mldsa87_p384_file(&salt_secret, &mut devices[..1]);
        let salt = file.salt(&salt_secret, 0).unwrap();
        let (first_device, first) = &mut devices[0];
        let output = first_device.hmac_secret(first, &salt).unwrap();
        let dek = file.unwrap_dek(0, &output).unwrap();
        let pending = file.prepare_wrap(&salt_secret).unwrap();
        let (second_device, second_credential) = &mut devices[1];
        let second = second_device
            .hmac_secret(second_credential, &pending.salt)
            .unwrap();
        file.add_wrap(&dek, second_credential.clone(), pending, &second)
            .unwrap();
        assert_eq!(
            file.decrypt(1, &second).unwrap().as_bytes(),
            secret.as_bytes()
        );
        assert_eq!(
            file.decrypt_seed(&dek).unwrap().as_bytes(),
            secret.as_bytes()
        );
    }

    #[test]
    fn each_security_key_decrypts_the_seed() {
        let salt_secret = SaltSecret::generate().unwrap();
        let mut devices = two_devices();
        let (seed, file) = make_file(&salt_secret, &mut devices);
        for (index, (device, _)) in devices.iter_mut().enumerate() {
            let decrypted = decrypt_with(&file, &salt_secret, index, device).unwrap();
            assert_eq!(decrypted.as_bytes(), seed.as_bytes());
        }
    }

    #[test]
    fn the_decrypted_signing_key_signs_for_the_public_key() {
        let salt_secret = SaltSecret::generate().unwrap();
        let mut devices = two_devices();
        let (seed, file) = make_file(&salt_secret, &mut devices);
        let (_, output) = unlock(&file, &salt_secret, &mut devices[0]);
        let signing_key = file.decrypt_signing_key(0, &output).unwrap();
        assert_eq!(signing_key.public_key(), seed.public_key());
        let signature = signing_key.sign(b"message").unwrap();
        seed.public_key().verify(b"message", &signature).unwrap();
        let wrong = HmacSecretOutput::from_bytes(&[9; 32]);
        assert_eq!(
            file.decrypt_signing_key(0, &wrong).unwrap_err(),
            KeyFileError::DecryptionFailed
        );
    }

    #[test]
    fn wrong_device_fails() {
        let salt_secret = SaltSecret::generate().unwrap();
        let mut devices = two_devices();
        let (_, file) = make_file(&salt_secret, &mut devices);
        let mut other = SoftDevice { secret: [3; 32] };
        assert_eq!(
            decrypt_with(&file, &salt_secret, 0, &mut other).unwrap_err(),
            KeyFileError::DecryptionFailed
        );
    }

    #[test]
    fn wrong_salt_secret_is_detected() {
        let salt_secret = SaltSecret::generate().unwrap();
        let (_, file) = make_file(&salt_secret, &mut two_devices());
        let other = SaltSecret::generate().unwrap();
        assert_eq!(
            file.salt(&other, 0).unwrap_err(),
            KeyFileError::WrongSaltSecret
        );
        assert_eq!(
            file.prepare_wrap(&other).unwrap_err(),
            KeyFileError::WrongSaltSecret
        );
    }

    #[test]
    fn salts_differ_per_wrap_and_per_salt_secret() {
        let salt_secret = SaltSecret::generate().unwrap();
        let (_, file) = make_file(&salt_secret, &mut two_devices());
        assert_ne!(
            file.salt(&salt_secret, 0).unwrap().as_bytes(),
            file.salt(&salt_secret, 1).unwrap().as_bytes()
        );
        let other = SaltSecret::from_bytes(&[0; SECRET_LENGTH]);
        let same_nonce = other.salt(&file.file_id, &file.wraps[0].salt_nonce);
        assert_ne!(
            same_nonce.as_bytes(),
            file.salt(&salt_secret, 0).unwrap().as_bytes()
        );
    }

    #[test]
    fn file_round_trip() {
        let salt_secret = SaltSecret::generate().unwrap();
        let (_, file) = make_file(&salt_secret, &mut two_devices());
        let armored = file.to_armored();
        assert!(armored.starts_with("-----BEGIN AGENT-CRABS PRIVATE KEY-----\n"));
        assert_eq!(KeyFile::from_armored(&armored).unwrap(), file);
    }

    #[test]
    fn a_checked_wrap_needs_the_right_output_and_an_unchanged_file() {
        let salt_secret = SaltSecret::generate().unwrap();
        let mut devices = two_devices();
        let (_, file) = make_file(&salt_secret, &mut devices);
        let wrong = HmacSecretOutput::from_bytes(&[9; SECRET_LENGTH]);
        assert_eq!(
            file.check_wrap(0, &wrong),
            Err(KeyFileError::DecryptionFailed)
        );
        let body = file.encode();
        for (index, (device, credential)) in devices.iter_mut().enumerate() {
            let salt = file.salt(&salt_secret, index).unwrap();
            let output = device.hmac_secret(credential, &salt).unwrap();
            assert_eq!(file.check_wrap(index, &output), Ok(()));
            for position in 0..body.len() {
                for bit in 0..8 {
                    let mut changed = body.clone();
                    changed[position] ^= 1 << bit;
                    let Ok(changed_file) = KeyFile::decode(&changed) else {
                        continue;
                    };
                    let unchanged_path = changed_file.wraps.get(index) == file.wraps.get(index)
                        && changed_file.public_key == file.public_key
                        && changed_file.file_id == file.file_id
                        && changed_file.comment == file.comment
                        && changed_file.salt_secret_id == file.salt_secret_id
                        && changed_file.payload == file.payload
                        && changed_file.payload_nonce == file.payload_nonce;
                    assert!(
                        changed_file.check_wrap(index, &output).is_err() || unchanged_path,
                        "bit {bit} of byte {position} wasn't detected"
                    );
                }
            }
        }
    }

    #[test]
    fn every_changed_bit_is_detected() {
        let salt_secret = SaltSecret::generate().unwrap();
        let mut devices = two_devices();
        let (_, file) = make_file(&salt_secret, &mut devices);
        let body = file.encode();
        for position in 0..body.len() {
            for bit in 0..8 {
                let mut changed = body.clone();
                changed[position] ^= 1 << bit;
                let Ok(changed_file) = KeyFile::decode(&changed) else {
                    continue;
                };
                for (index, (device, _)) in devices.iter_mut().enumerate() {
                    let result = decrypt_with(&changed_file, &salt_secret, index, device);
                    let unchanged_path = changed_file.wraps.get(index) == file.wraps.get(index)
                        && changed_file.public_key == file.public_key
                        && changed_file.file_id == file.file_id
                        && changed_file.comment == file.comment
                        && changed_file.salt_secret_id == file.salt_secret_id
                        && changed_file.payload == file.payload
                        && changed_file.payload_nonce == file.payload_nonce;
                    assert!(
                        result.is_err() || unchanged_path,
                        "bit {bit} of byte {position} wasn't detected"
                    );
                }
            }
        }
    }

    #[test]
    fn removed_and_reordered_wraps_keep_the_other_paths() {
        let salt_secret = SaltSecret::generate().unwrap();
        let mut devices = two_devices();
        let (seed, mut file) = make_file(&salt_secret, &mut devices);
        file.wraps.swap(0, 1);
        let decrypted = decrypt_with(&file, &salt_secret, 0, &mut devices[1].0).unwrap();
        assert_eq!(decrypted.as_bytes(), seed.as_bytes());
        let removed = file.remove_wrap(0).unwrap();
        assert_eq!(removed.credential, devices[1].1);
        let decrypted = decrypt_with(&file, &salt_secret, 0, &mut devices[0].0).unwrap();
        assert_eq!(decrypted.as_bytes(), seed.as_bytes());
        assert_eq!(file.remove_wrap(0).unwrap_err(), KeyFileError::LastWrap);
        assert_eq!(file.remove_wrap(5).unwrap_err(), KeyFileError::NoWrap(5));
        assert_eq!(
            KeyFileError::NoWrap(0).to_string(),
            "the key has no security key number 1"
        );
    }

    #[test]
    fn added_wrap_decrypts() {
        let salt_secret = SaltSecret::generate().unwrap();
        let mut devices = two_devices();
        let (seed, mut file) = make_file(&salt_secret, &mut devices[..1]);
        let (dek, _) = unlock(&file, &salt_secret, &mut devices[0]);
        let (device, credential) = &mut devices[1];
        let pending = file.prepare_wrap(&salt_secret).unwrap();
        let output = device.hmac_secret(credential, &pending.salt).unwrap();
        file.add_wrap(&dek, credential.clone(), pending, &output)
            .unwrap();
        let decrypted = decrypt_with(&file, &salt_secret, 1, device).unwrap();
        assert_eq!(decrypted.as_bytes(), seed.as_bytes());
        let pending = file.prepare_wrap(&salt_secret).unwrap();
        assert_eq!(
            file.add_wrap(&dek, credential.clone(), pending, &output)
                .unwrap_err(),
            KeyFileError::DuplicateCredential
        );
    }

    #[test]
    fn pending_wraps_of_another_file_are_rejected() {
        let salt_secret = SaltSecret::generate().unwrap();
        let mut devices = two_devices();
        let (_, mut first) = make_file(&salt_secret, &mut devices[..1]);
        let (_, second) = make_file(&salt_secret, &mut devices[..1]);
        let (dek, output) = unlock(&first, &salt_secret, &mut devices[0]);
        let foreign = second.prepare_wrap(&salt_secret).unwrap();
        assert_eq!(
            first
                .add_wrap(&dek, credential(b"new"), foreign, &output)
                .unwrap_err(),
            KeyFileError::OtherFile
        );
        let (other_dek, _) = unlock(&second, &salt_secret, &mut devices[0]);
        let own = first.prepare_wrap(&salt_secret).unwrap();
        assert_eq!(
            first
                .add_wrap(&other_dek, credential(b"new"), own, &output)
                .unwrap_err(),
            KeyFileError::OtherFile
        );
        assert_eq!(first.wraps.len(), 1);
        let seed = CompositeSeed::generate().unwrap();
        let new = NewKeyFile::new(&salt_secret).unwrap();
        let other = NewKeyFile::new(&salt_secret).unwrap();
        let pending = other.prepare_wrap(&salt_secret).unwrap();
        let (device, device_credential) = &mut devices[0];
        let output = device
            .hmac_secret(device_credential, &pending.salt)
            .unwrap();
        assert_eq!(
            new.finish(&seed, "", vec![(credential(b"x"), pending, output)])
                .unwrap_err(),
            KeyFileError::OtherFile
        );
    }

    #[test]
    fn wrap_moved_to_another_file_fails() {
        let salt_secret = SaltSecret::generate().unwrap();
        let mut devices = two_devices();
        let (_, first) = make_file(&salt_secret, &mut devices);
        let (_, mut second) = make_file(&salt_secret, &mut devices);
        second.wraps[0] = first.wraps[0].clone();
        assert!(decrypt_with(&second, &salt_secret, 0, &mut devices[0].0).is_err());
    }

    #[test]
    fn creation_limits_are_enforced() {
        let salt_secret = SaltSecret::generate().unwrap();
        let seed = CompositeSeed::generate().unwrap();
        let long_comment = "x".repeat(MAXIMUM_COMMENT_LENGTH + 1);
        for (comment, error) in [
            (long_comment.as_str(), KeyFileError::TooLong("comment")),
            ("a\x1bb", KeyFileError::ControlCharacter("comment")),
            ("a\u{200b}b", KeyFileError::ControlCharacter("comment")),
            ("", KeyFileError::NoSecurityKeys),
        ] {
            let new = NewKeyFile::new(&salt_secret).unwrap();
            assert_eq!(new.finish(&seed, comment, Vec::new()).unwrap_err(), error);
        }
        let mut devices = two_devices();
        let (_, mut file) = make_file(&salt_secret, &mut devices[..1]);
        let (dek, output) = unlock(&file, &salt_secret, &mut devices[0]);
        let mut long_label = credential(b"long");
        long_label.label = "x".repeat(MAXIMUM_LABEL_LENGTH + 1).into();
        let mut control_label = credential(b"control");
        control_label.label = "a\nb".into();
        let mut hidden_label = credential(b"hidden");
        hidden_label.label = "a\u{202e}b".into();
        let mut foreign = credential(b"foreign");
        foreign.rp_id = "example.com".into();
        let mut inconsistent = credential(b"inconsistent");
        inconsistent.flags = WrapFlags::new(false, true);
        for (credential, error) in [
            (long_label, KeyFileError::TooLong("security key label")),
            (
                control_label,
                KeyFileError::ControlCharacter("security key label"),
            ),
            (
                hidden_label,
                KeyFileError::ControlCharacter("security key label"),
            ),
            (foreign, KeyFileError::WrongRelyingParty),
            (inconsistent, KeyFileError::InvalidFlags),
        ] {
            let pending = file.prepare_wrap(&salt_secret).unwrap();
            assert_eq!(
                file.add_wrap(&dek, credential, pending, &output)
                    .unwrap_err(),
                error
            );
        }
        for number in 1..MAXIMUM_WRAPS - 1 {
            let id = format!("extra {number}");
            let pending = file.prepare_wrap(&salt_secret).unwrap();
            file.add_wrap(&dek, credential(id.as_bytes()), pending, &output)
                .unwrap();
        }
        let spare = file.prepare_wrap(&salt_secret).unwrap();
        let last = file.prepare_wrap(&salt_secret).unwrap();
        file.add_wrap(&dek, credential(b"last"), last, &output)
            .unwrap();
        assert_eq!(file.wraps.len(), MAXIMUM_WRAPS);
        assert_eq!(
            file.prepare_wrap(&salt_secret).unwrap_err(),
            KeyFileError::TooManyWraps
        );
        assert_eq!(
            file.add_wrap(&dek, credential(b"one more"), spare, &output)
                .unwrap_err(),
            KeyFileError::TooManyWraps
        );
    }

    fn wire_string(bytes: &[u8]) -> Vec<u8> {
        let mut encoded = u32::try_from(bytes.len()).unwrap().to_be_bytes().to_vec();
        encoded.extend_from_slice(bytes);
        encoded
    }

    #[test]
    fn associated_data_has_the_planned_layout() {
        let seed = CompositeSeed::from_bytes(&[2; composite::SEED_LENGTH]);
        let public_key = seed.public_key();
        let file_id = [1; FILE_ID_LENGTH];
        let credential = Credential {
            rp_id: RP_ID.into(),
            credential_id: b"cred".as_slice().into(),
            flags: WrapFlags::new(true, true),
            aaguid: [4; AAGUID_LENGTH],
            label: "Key".into(),
        };
        let salt_nonce = [5; SALT_NONCE_LENGTH];
        let nonce = [6; NONCE_LENGTH];
        let mut expected = b"agent-crabs wrap v1".to_vec();
        expected.extend_from_slice(&file_id);
        expected.extend_from_slice(public_key.as_bytes());
        expected.extend(wire_string(b"agent-crabs"));
        expected.extend(wire_string(b"cred"));
        expected.extend(wire_string(&salt_nonce));
        expected.push(3);
        expected.extend(wire_string(&[4; AAGUID_LENGTH]));
        expected.extend(wire_string(b"Key"));
        expected.extend(wire_string(&nonce));
        assert_eq!(
            Wrap::associated_data(&file_id, &public_key, &credential, &salt_nonce, &nonce),
            expected
        );
        let file = KeyFile {
            public_key: public_key.clone(),
            comment: "user@host".into(),
            file_id,
            salt_secret_id: [7; SALT_SECRET_ID_LENGTH],
            wraps: Vec::new(),
            payload_nonce: [0; NONCE_LENGTH],
            payload: [0; PAYLOAD_LENGTH],
        };
        let mut expected = b"agent-crabs payload v1".to_vec();
        expected.extend_from_slice(&file_id);
        expected.extend_from_slice(&[7; SALT_SECRET_ID_LENGTH]);
        expected.extend_from_slice(public_key.as_bytes());
        expected.extend(wire_string(b"user@host"));
        assert_eq!(file.payload_associated_data(), expected);
    }

    #[test]
    fn decode_limits_are_enforced() {
        let salt_secret = SaltSecret::generate().unwrap();
        let (_, file) = make_file(&salt_secret, &mut two_devices());
        let mut long_comment = file.clone();
        long_comment.comment = "x".repeat(MAXIMUM_COMMENT_LENGTH + 1).into();
        let mut control_comment = file.clone();
        control_comment.comment = "a\x07".into();
        let mut duplicate = file.clone();
        duplicate.wraps[1].credential.credential_id =
            duplicate.wraps[0].credential.credential_id.clone();
        let mut long_id = file.clone();
        long_id.wraps[0].credential.credential_id =
            vec![0; MAXIMUM_CREDENTIAL_ID_LENGTH + 1].into();
        let mut foreign = file.clone();
        foreign.wraps[0].credential.rp_id = "example.com".into();
        let mut many = file.clone();
        for number in 0..MAXIMUM_WRAPS {
            let mut wrap = many.wraps[0].clone();
            wrap.credential.credential_id = format!("extra {number}").into_bytes().into();
            many.wraps.push(wrap);
        }
        for (changed, error) in [
            (long_comment, KeyFileError::TooLong("comment")),
            (control_comment, KeyFileError::ControlCharacter("comment")),
            (duplicate, KeyFileError::DuplicateCredential),
            (long_id, KeyFileError::TooLong("credential ID")),
            (foreign, KeyFileError::WrongRelyingParty),
            (many, KeyFileError::TooManyWraps),
        ] {
            assert_eq!(KeyFile::decode(&changed.encode()).unwrap_err(), error);
        }
        let mut no_wraps = file.clone();
        no_wraps.wraps.clear();
        assert!(KeyFile::decode(&no_wraps.encode()).is_err());
        let body = file.encode();
        let mut trailing = body.clone();
        trailing.push(0);
        assert!(KeyFile::decode(&trailing).is_err());
        for length in 0..body.len() {
            assert!(KeyFile::decode(&body[..length]).is_err());
        }
    }

    #[test]
    fn invalid_flags_are_rejected() {
        assert_eq!(WrapFlags::from_byte(4), Err(KeyFileError::InvalidFlags));
        assert_eq!(WrapFlags::from_byte(2), Err(KeyFileError::InvalidFlags));
        assert_eq!(WrapFlags::from_byte(3).unwrap(), WrapFlags::new(true, true));
        assert_eq!(
            WrapFlags::from_byte(1).unwrap(),
            WrapFlags::new(true, false)
        );
        assert_eq!(
            WrapFlags::from_byte(0).unwrap(),
            WrapFlags::new(false, false)
        );
    }

    #[test]
    fn debug_output_hides_secrets() {
        let salt_secret = SaltSecret::from_bytes(&[7; SECRET_LENGTH]);
        assert_eq!(format!("{salt_secret:?}"), "SaltSecret(..)");
        let output = HmacSecretOutput::from_bytes(&[7; SECRET_LENGTH]);
        assert_eq!(format!("{output:?}"), "HmacSecretOutput(..)");
        let new = NewKeyFile::new(&salt_secret).unwrap();
        assert_eq!(format!("{new:?}"), "NewKeyFile(..)");
        let pending = new.prepare_wrap(&salt_secret).unwrap();
        assert!(format!("{pending:?}").contains("HmacSecretSalt(..)"));
    }
}
