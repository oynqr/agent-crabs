use std::fmt;

use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::{Tag, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::armor;
use crate::composite::{self, CompositePublicKey, CompositeSeed};
use crate::key::PublicKey;
use crate::wire::{self, FormatError, Reader, Writer};

pub const RP_ID: &str = "agent-crabs";
const MAGIC: &str = "agent-crabs-key-v1";
const ARMOR_LABEL: &str = "AGENT-CRABS PRIVATE KEY";
const SALT_ID_CONTEXT: &[u8] = b"agent-crabs salt id v1";
const SALT_CONTEXT: &[u8] = b"agent-crabs salt v1";
const KEK_CONTEXT: &[u8] = b"agent-crabs kek v1";
const WRAP_CONTEXT: &[u8] = b"agent-crabs wrap v1";
const PAYLOAD_CONTEXT: &[u8] = b"agent-crabs payload v1";

pub const SECRET_LENGTH: usize = 32;
pub const FILE_ID_LENGTH: usize = 32;
pub const SALT_SECRET_ID_LENGTH: usize = 16;
pub const SALT_NONCE_LENGTH: usize = 32;
pub const AAGUID_LENGTH: usize = 16;
const NONCE_LENGTH: usize = 24;
const TAG_LENGTH: usize = 16;
const DEK_LENGTH: usize = 32;
const WRAPPED_DEK_LENGTH: usize = DEK_LENGTH + TAG_LENGTH;
const PAYLOAD_LENGTH: usize = composite::SEED_LENGTH + TAG_LENGTH;

pub const MAXIMUM_WRAPS: usize = 16;
pub const MAXIMUM_COMMENT_LENGTH: usize = 1024;
pub const MAXIMUM_CREDENTIAL_ID_LENGTH: usize = 1024;
pub const MAXIMUM_LABEL_LENGTH: usize = 256;
pub const MAXIMUM_RP_ID_LENGTH: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyFileError {
    Format(FormatError),
    Randomness,
    WrongSaltSecret,
    DecryptionFailed,
    NoWrap(usize),
    TooManyWraps,
    LastWrap,
    TooLong(&'static str),
}

impl fmt::Display for KeyFileError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Format(error) => error.fmt(formatter),
            Self::Randomness => formatter.write_str("the system did not supply random data"),
            Self::WrongSaltSecret => {
                formatter.write_str("the key was made with a different salt secret")
            }
            Self::DecryptionFailed => formatter.write_str(
                "the key could not be decrypted; the file or the security key response is not correct",
            ),
            Self::NoWrap(index) => write!(formatter, "the key has no security key number {index}"),
            Self::TooManyWraps => write!(
                formatter,
                "a key can have a maximum of {MAXIMUM_WRAPS} security keys"
            ),
            Self::LastWrap => {
                formatter.write_str("the last security key of a key cannot be removed")
            }
            Self::TooLong(field) => write!(formatter, "the {field} is too long"),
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
        credential_id: &[u8],
        salt_nonce: &[u8; SALT_NONCE_LENGTH],
    ) -> HmacSecretSalt {
        let mut length_prefixed_credential_id =
            Vec::with_capacity(wire::string_length(credential_id.len()));
        length_prefixed_credential_id.put_string(credential_id);
        HmacSecretSalt(*hmac_sha256(
            &self.0[..],
            &[
                SALT_CONTEXT,
                file_id,
                &length_prefixed_credential_id,
                salt_nonce,
            ],
        ))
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

#[derive(PartialEq, Eq)]
pub struct HmacSecretSalt(pub [u8; SECRET_LENGTH]);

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

pub struct Dek(Box<[u8; DEK_LENGTH]>);

impl Dek {
    fn generate() -> Result<Self, KeyFileError> {
        let mut dek = Self(Box::new([0; DEK_LENGTH]));
        getrandom::fill(&mut dek.0[..]).map_err(|_| KeyFileError::Randomness)?;
        Ok(dek)
    }

    fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new_from_slice(&self.0[..]).expect("the DEK has the key length")
    }
}

impl Drop for Dek {
    fn drop(&mut self) {
        self.0.zeroize();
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

    pub const fn uv_required(self) -> bool {
        self.0 & Self::UV_REQUIRED != 0
    }

    pub const fn cred_protect_pin(self) -> bool {
        self.0 & Self::CRED_PROTECT_PIN != 0
    }

    fn from_byte(byte: u8) -> wire::Result<Self> {
        if byte & !Self::KNOWN == 0 {
            Ok(Self(byte))
        } else {
            Err(FormatError("the security key flags are not known"))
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
    fn check(&self) -> Result<(), KeyFileError> {
        check_length(self.rp_id.len(), MAXIMUM_RP_ID_LENGTH, "relying party ID")?;
        check_length(
            self.credential_id.len(),
            MAXIMUM_CREDENTIAL_ID_LENGTH,
            "credential ID",
        )?;
        check_length(self.label.len(), MAXIMUM_LABEL_LENGTH, "security key label")
    }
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
    salt_nonce: [u8; SALT_NONCE_LENGTH],
    pub salt: HmacSecretSalt,
}

impl Wrap {
    fn associated_data(
        file_id: &[u8; FILE_ID_LENGTH],
        public_key: &CompositePublicKey,
        credential: &Credential,
        salt_nonce: &[u8; SALT_NONCE_LENGTH],
        nonce: &[u8; NONCE_LENGTH],
    ) -> Vec<u8> {
        let mut data = Vec::new();
        data.put_bytes(WRAP_CONTEXT);
        data.put_bytes(file_id);
        data.put_bytes(public_key.as_bytes());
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
        let rp_id = reader.str()?.into();
        let credential_id = reader.string()?.into();
        let salt_nonce = *reader.fixed_string()?;
        let flags = WrapFlags::from_byte(reader.u8()?)?;
        let aaguid = *reader.fixed_string()?;
        let label = reader.str()?.into();
        let credential = Credential {
            rp_id,
            credential_id,
            flags,
            aaguid,
            label,
        };
        credential.check()?;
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyFile {
    public_key: CompositePublicKey,
    comment: Box<str>,
    file_id: [u8; FILE_ID_LENGTH],
    salt_secret_id: [u8; SALT_SECRET_ID_LENGTH],
    wraps: Vec<Wrap>,
    payload_nonce: [u8; NONCE_LENGTH],
    payload: [u8; PAYLOAD_LENGTH],
}

impl KeyFile {
    pub const fn public_key(&self) -> &CompositePublicKey {
        &self.public_key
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
        data.put_bytes(self.public_key.as_bytes());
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
        Ok(salt_secret.salt(
            &self.file_id,
            &wrap.credential.credential_id,
            &wrap.salt_nonce,
        ))
    }

    pub fn prepare_wrap(
        &self,
        salt_secret: &SaltSecret,
        credential_id: &[u8],
    ) -> Result<PendingWrap, KeyFileError> {
        self.check_salt_secret(salt_secret)?;
        prepare_wrap(salt_secret, &self.file_id, credential_id)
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
        let mut dek = Dek(Box::new([0; DEK_LENGTH]));
        dek.0.copy_from_slice(ciphertext);
        kek(output, &self.file_id, &wrap.credential.credential_id)
            .decrypt_inout_detached(
                &XNonce::from(wrap.nonce),
                &associated_data,
                (&mut dek.0[..]).into(),
                &Tag::try_from(tag).expect("the wrapped DEK has a tag"),
            )
            .map_err(|_| KeyFileError::DecryptionFailed)?;
        Ok(dek)
    }

    pub fn decrypt_seed(&self, dek: &Dek) -> Result<CompositeSeed, KeyFileError> {
        let (ciphertext, tag) = self.payload.split_at(composite::SEED_LENGTH);
        let mut seed = Zeroizing::new([0; composite::SEED_LENGTH]);
        seed.copy_from_slice(ciphertext);
        dek.cipher()
            .decrypt_inout_detached(
                &XNonce::from(self.payload_nonce),
                &self.payload_associated_data(),
                (&mut seed[..]).into(),
                &Tag::try_from(tag).expect("the payload has a tag"),
            )
            .map_err(|_| KeyFileError::DecryptionFailed)?;
        let seed = CompositeSeed::from_bytes(&seed);
        if seed.public_key() == self.public_key {
            Ok(seed)
        } else {
            Err(KeyFileError::DecryptionFailed)
        }
    }

    pub fn decrypt(
        &self,
        index: usize,
        output: &HmacSecretOutput,
    ) -> Result<CompositeSeed, KeyFileError> {
        self.decrypt_seed(&self.unwrap_dek(index, output)?)
    }

    pub fn add_wrap(
        &mut self,
        dek: &Dek,
        credential: Credential,
        pending: &PendingWrap,
        output: &HmacSecretOutput,
    ) -> Result<(), KeyFileError> {
        if self.wraps.len() >= MAXIMUM_WRAPS {
            return Err(KeyFileError::TooManyWraps);
        }
        credential.check()?;
        let nonce = random()?;
        let associated_data = Wrap::associated_data(
            &self.file_id,
            &self.public_key,
            &credential,
            &pending.salt_nonce,
            &nonce,
        );
        let mut wrapped_dek = [0; WRAPPED_DEK_LENGTH];
        let (ciphertext, tag) = wrapped_dek.split_at_mut(DEK_LENGTH);
        ciphertext.copy_from_slice(&dek.0[..]);
        let computed_tag = kek(output, &self.file_id, &credential.credential_id)
            .encrypt_inout_detached(&XNonce::from(nonce), &associated_data, ciphertext.into())
            .expect("XChaCha20-Poly1305 encrypts a DEK");
        tag.copy_from_slice(&computed_tag);
        self.wraps.push(Wrap {
            credential,
            salt_nonce: pending.salt_nonce,
            nonce,
            wrapped_dek,
        });
        Ok(())
    }

    pub fn remove_wrap(&mut self, index: usize) -> Result<Wrap, KeyFileError> {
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
        body.put_string(&PublicKey::MlDsa44Ed25519(self.public_key.clone()).to_blob());
        body.put_str(&self.comment);
        body.put_string(&self.file_id);
        body.put_string(&self.salt_secret_id);
        body.put_u32(u32::try_from(self.wraps.len()).expect("a key has at most 16 wraps"));
        for wrap in &self.wraps {
            wrap.write(&mut body);
        }
        body.put_string(&self.payload_nonce);
        body.put_string(&self.payload);
        body
    }

    pub fn to_armored(&self) -> String {
        armor::encode(&self.encode(), ARMOR_LABEL)
    }

    pub fn decode(body: &[u8]) -> Result<Self, KeyFileError> {
        let mut reader = Reader::new(body);
        if reader.str()? != MAGIC {
            return Err(FormatError("the file is not an agent-crabs key").into());
        }
        let PublicKey::MlDsa44Ed25519(public_key) = PublicKey::from_blob(reader.string()?)? else {
            return Err(FormatError("the key is not an ssh-mldsa44-ed25519 key").into());
        };
        let comment = reader.str()?;
        check_length(comment.len(), MAXIMUM_COMMENT_LENGTH, "comment")?;
        let file_id = *reader.fixed_string()?;
        let salt_secret_id = *reader.fixed_string()?;
        let count = usize::try_from(reader.u32()?).map_err(|_| KeyFileError::TooManyWraps)?;
        if count == 0 {
            return Err(FormatError("the key has no security keys").into());
        }
        if count > MAXIMUM_WRAPS {
            return Err(KeyFileError::TooManyWraps);
        }
        let mut wraps = Vec::with_capacity(count);
        for _ in 0..count {
            wraps.push(Wrap::read(&mut reader)?);
        }
        let payload_nonce = *reader.fixed_string()?;
        let payload = *reader.fixed_string()?;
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

fn prepare_wrap(
    salt_secret: &SaltSecret,
    file_id: &[u8; FILE_ID_LENGTH],
    credential_id: &[u8],
) -> Result<PendingWrap, KeyFileError> {
    let salt_nonce = random()?;
    Ok(PendingWrap {
        salt_nonce,
        salt: salt_secret.salt(file_id, credential_id, &salt_nonce),
    })
}

pub struct NewKeyFile {
    file_id: [u8; FILE_ID_LENGTH],
    salt_secret_id: [u8; SALT_SECRET_ID_LENGTH],
    dek: Dek,
}

impl NewKeyFile {
    pub fn new(salt_secret: &SaltSecret) -> Result<Self, KeyFileError> {
        Ok(Self {
            file_id: random()?,
            salt_secret_id: salt_secret.id(),
            dek: Dek::generate()?,
        })
    }

    pub fn prepare_wrap(
        &self,
        salt_secret: &SaltSecret,
        credential_id: &[u8],
    ) -> Result<PendingWrap, KeyFileError> {
        if salt_secret.id() != self.salt_secret_id {
            return Err(KeyFileError::WrongSaltSecret);
        }
        prepare_wrap(salt_secret, &self.file_id, credential_id)
    }

    pub fn finish(
        self,
        seed: &CompositeSeed,
        comment: &str,
        wraps: Vec<(Credential, PendingWrap, HmacSecretOutput)>,
    ) -> Result<KeyFile, KeyFileError> {
        check_length(comment.len(), MAXIMUM_COMMENT_LENGTH, "comment")?;
        if wraps.is_empty() {
            return Err(KeyFileError::LastWrap);
        }
        if wraps.len() > MAXIMUM_WRAPS {
            return Err(KeyFileError::TooManyWraps);
        }
        let mut file = KeyFile {
            public_key: seed.public_key(),
            comment: comment.into(),
            file_id: self.file_id,
            salt_secret_id: self.salt_secret_id,
            wraps: Vec::with_capacity(wraps.len()),
            payload_nonce: random()?,
            payload: [0; PAYLOAD_LENGTH],
        };
        let associated_data = file.payload_associated_data();
        let (ciphertext, tag) = file.payload.split_at_mut(composite::SEED_LENGTH);
        ciphertext.copy_from_slice(seed.as_bytes());
        let computed_tag = self
            .dek
            .cipher()
            .encrypt_inout_detached(
                &XNonce::from(file.payload_nonce),
                &associated_data,
                ciphertext.into(),
            )
            .expect("XChaCha20-Poly1305 encrypts a seed");
        tag.copy_from_slice(&computed_tag);
        for (credential, pending, output) in wraps {
            file.add_wrap(&self.dek, credential, &pending, &output)?;
        }
        Ok(file)
    }
}

impl fmt::Debug for NewKeyFile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("NewKeyFile(..)")
    }
}

pub trait HmacSecret {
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
            credential: &Credential,
            salt: &HmacSecretSalt,
        ) -> Result<HmacSecretOutput, ()> {
            let output = hmac_sha256(
                &self.secret,
                &[
                    &credential.credential_id,
                    &[u8::from(credential.flags.uv_required())],
                    &salt.0,
                ],
            );
            Ok(HmacSecretOutput::from_bytes(&output))
        }
    }

    fn credential(id: &[u8]) -> Credential {
        Credential {
            rp_id: RP_ID.into(),
            credential_id: id.into(),
            flags: WrapFlags::new(false, false),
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
            let pending = new
                .prepare_wrap(salt_secret, &credential.credential_id)
                .unwrap();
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
    }

    #[test]
    fn salts_differ_per_wrap_and_per_salt_secret() {
        let salt_secret = SaltSecret::generate().unwrap();
        let (_, file) = make_file(&salt_secret, &mut two_devices());
        assert_ne!(
            file.salt(&salt_secret, 0).unwrap(),
            file.salt(&salt_secret, 1).unwrap()
        );
        let other = SaltSecret::from_bytes(&[0; SECRET_LENGTH]);
        let same_nonce = other.salt(&file.file_id, b"first", &file.wraps[0].salt_nonce);
        assert_ne!(same_nonce, file.salt(&salt_secret, 0).unwrap());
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
    fn every_changed_byte_is_detected() {
        let salt_secret = SaltSecret::generate().unwrap();
        let mut devices = two_devices();
        let (_, file) = make_file(&salt_secret, &mut devices);
        let body = file.encode();
        for position in 0..body.len() {
            let mut changed = body.clone();
            changed[position] ^= 0x01;
            let Ok(changed_file) = KeyFile::decode(&changed) else {
                continue;
            };
            for (index, (device, _)) in devices.iter_mut().enumerate() {
                let result = decrypt_with(&changed_file, &salt_secret, index, device);
                let unchanged_wrap = changed_file.wraps.get(index) == file.wraps.get(index)
                    && changed_file.public_key == file.public_key
                    && changed_file.file_id == file.file_id
                    && changed_file.comment == file.comment
                    && changed_file.salt_secret_id == file.salt_secret_id
                    && changed_file.payload == file.payload
                    && changed_file.payload_nonce == file.payload_nonce;
                assert!(
                    result.is_err() || unchanged_wrap,
                    "a change at byte {position} was not detected"
                );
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
    }

    #[test]
    fn added_wrap_decrypts() {
        let salt_secret = SaltSecret::generate().unwrap();
        let mut devices = two_devices();
        let (seed, mut file) = make_file(&salt_secret, &mut devices[..1]);
        let salt = file.salt(&salt_secret, 0).unwrap();
        let (first_device, first_credential) = &mut devices[0];
        let output = first_device.hmac_secret(first_credential, &salt).unwrap();
        let dek = file.unwrap_dek(0, &output).unwrap();
        let (device, credential) = &mut devices[1];
        let pending = file
            .prepare_wrap(&salt_secret, &credential.credential_id)
            .unwrap();
        let output = device.hmac_secret(credential, &pending.salt).unwrap();
        file.add_wrap(&dek, credential.clone(), &pending, &output)
            .unwrap();
        let decrypted = decrypt_with(&file, &salt_secret, 1, device).unwrap();
        assert_eq!(decrypted.as_bytes(), seed.as_bytes());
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
    fn limits_are_enforced() {
        let salt_secret = SaltSecret::generate().unwrap();
        let seed = CompositeSeed::generate().unwrap();
        let new = NewKeyFile::new(&salt_secret).unwrap();
        let long_comment = "x".repeat(MAXIMUM_COMMENT_LENGTH + 1);
        assert_eq!(
            new.finish(&seed, &long_comment, Vec::new()).unwrap_err(),
            KeyFileError::TooLong("comment")
        );
        let new = NewKeyFile::new(&salt_secret).unwrap();
        assert_eq!(
            new.finish(&seed, "", Vec::new()).unwrap_err(),
            KeyFileError::LastWrap
        );
        let mut devices = two_devices();
        let (_, mut file) = make_file(&salt_secret, &mut devices[..1]);
        let salt = file.salt(&salt_secret, 0).unwrap();
        let (first_device, first_credential) = &mut devices[0];
        let output = first_device.hmac_secret(first_credential, &salt).unwrap();
        let dek = file.unwrap_dek(0, &output).unwrap();
        let mut long_label = credential(b"long");
        long_label.label = "x".repeat(MAXIMUM_LABEL_LENGTH + 1).into();
        let pending = file.prepare_wrap(&salt_secret, b"long").unwrap();
        assert_eq!(
            file.add_wrap(&dek, long_label, &pending, &output)
                .unwrap_err(),
            KeyFileError::TooLong("security key label")
        );
        for number in 0..MAXIMUM_WRAPS {
            let id = format!("extra {number}");
            let pending = file.prepare_wrap(&salt_secret, id.as_bytes()).unwrap();
            let result = file.add_wrap(&dek, credential(id.as_bytes()), &pending, &output);
            assert!(file.wraps.len() <= MAXIMUM_WRAPS);
            if number + 1 == MAXIMUM_WRAPS {
                assert_eq!(result.unwrap_err(), KeyFileError::TooManyWraps);
            }
        }
    }

    #[test]
    fn unknown_flags_are_rejected() {
        assert!(WrapFlags::from_byte(4).is_err());
        assert_eq!(WrapFlags::from_byte(3).unwrap(), WrapFlags::new(true, true));
    }

    #[test]
    fn debug_output_hides_secrets() {
        let salt_secret = SaltSecret::from_bytes(&[7; SECRET_LENGTH]);
        assert_eq!(format!("{salt_secret:?}"), "SaltSecret(..)");
        let output = HmacSecretOutput::from_bytes(&[7; SECRET_LENGTH]);
        assert_eq!(format!("{output:?}"), "HmacSecretOutput(..)");
        assert_eq!(
            format!("{:?}", NewKeyFile::new(&salt_secret).unwrap()),
            "NewKeyFile(..)"
        );
    }
}
