use std::fmt;

use base64ct::{Base64, Base64Unpadded, Encoding as _};
use sha2::{Digest, Sha256};

use crate::composite::{self, CompositeError, CompositePublicKey};
use crate::wire::{self, FormatError, Reader, Writer};

pub const ED25519_ALGORITHM: &str = "ssh-ed25519";
pub const SK_ED25519_ALGORITHM: &str = "sk-ssh-ed25519@openssh.com";
pub const ED25519_PUBLIC_KEY_LENGTH: usize = 32;
pub const ED25519_SIGNATURE_LENGTH: usize = 64;

const SHA256_LENGTH: usize = 32;
const SK_SIGNED_DATA_LENGTH: usize = SHA256_LENGTH + 1 + size_of::<u32>() + SHA256_LENGTH;
const UNKNOWN_ALGORITHM: FormatError = FormatError("the key algorithm is not supported");

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureError {
    Format(FormatError),
    WrongAlgorithm,
    Invalid,
}

impl fmt::Display for SignatureError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Format(error) => error.fmt(formatter),
            Self::WrongAlgorithm => formatter.write_str("the signature algorithm is not correct"),
            Self::Invalid => formatter.write_str("the signature is not valid"),
        }
    }
}

impl std::error::Error for SignatureError {}

impl From<FormatError> for SignatureError {
    fn from(error: FormatError) -> Self {
        Self::Format(error)
    }
}

impl From<CompositeError> for SignatureError {
    fn from(_: CompositeError) -> Self {
        Self::Invalid
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PublicKey {
    MlDsa44Ed25519(CompositePublicKey),
    SkEd25519 {
        key: [u8; ED25519_PUBLIC_KEY_LENGTH],
        application: Box<str>,
    },
    Ed25519([u8; ED25519_PUBLIC_KEY_LENGTH]),
}

impl PublicKey {
    pub const fn algorithm(&self) -> &'static str {
        match self {
            Self::MlDsa44Ed25519(_) => composite::ALGORITHM,
            Self::SkEd25519 { .. } => SK_ED25519_ALGORITHM,
            Self::Ed25519(_) => ED25519_ALGORITHM,
        }
    }

    pub fn read(reader: &mut Reader<'_>) -> wire::Result<Self> {
        match reader.str()? {
            composite::ALGORITHM => Ok(Self::MlDsa44Ed25519(CompositePublicKey::from_bytes(
                reader.fixed_string()?,
            ))),
            SK_ED25519_ALGORITHM => Ok(Self::SkEd25519 {
                key: *reader.fixed_string()?,
                application: reader.str()?.into(),
            }),
            ED25519_ALGORITHM => Ok(Self::Ed25519(*reader.fixed_string()?)),
            _ => Err(UNKNOWN_ALGORITHM),
        }
    }

    pub fn from_blob(blob: &[u8]) -> wire::Result<Self> {
        let mut reader = Reader::new(blob);
        let key = Self::read(&mut reader)?;
        reader.finish()?;
        Ok(key)
    }

    pub fn blob_length(&self) -> usize {
        wire::string_length(self.algorithm().len())
            + match self {
                Self::MlDsa44Ed25519(_) => wire::string_length(composite::PUBLIC_KEY_LENGTH),
                Self::SkEd25519 { application, .. } => {
                    wire::string_length(ED25519_PUBLIC_KEY_LENGTH)
                        + wire::string_length(application.len())
                }
                Self::Ed25519(_) => wire::string_length(ED25519_PUBLIC_KEY_LENGTH),
            }
    }

    pub fn write_blob(&self, output: &mut Vec<u8>) {
        output.put_str(self.algorithm());
        match self {
            Self::MlDsa44Ed25519(key) => output.put_string(key.as_bytes()),
            Self::SkEd25519 { key, application } => {
                output.put_string(key);
                output.put_str(application);
            }
            Self::Ed25519(key) => output.put_string(key),
        }
    }

    pub fn to_blob(&self) -> Vec<u8> {
        let mut blob = Vec::with_capacity(self.blob_length());
        self.write_blob(&mut blob);
        blob
    }

    pub fn fingerprint(&self) -> Fingerprint {
        Fingerprint(Sha256::digest(self.to_blob()).into())
    }

    pub fn to_openssh_line(&self, comment: &str) -> String {
        let blob = self.to_blob();
        let algorithm = self.algorithm();
        let start = algorithm.len() + 1;
        let end = start + Base64::encoded_len(&blob);
        let mut line = Vec::with_capacity(end + 1 + comment.len());
        line.extend_from_slice(algorithm.as_bytes());
        line.push(b' ');
        line.resize(end, 0);
        Base64::encode(&blob, &mut line[start..end])
            .expect("the line has room for the Base64 text");
        if !comment.is_empty() {
            line.push(b' ');
            line.extend_from_slice(comment.as_bytes());
        }
        String::from_utf8(line).expect("the algorithm, the Base64 text and the comment are UTF-8")
    }

    pub fn from_openssh_line(line: &str) -> wire::Result<(Self, &str)> {
        const MISSING_KEY: FormatError = FormatError("the line has no public key");
        const BAD_BASE64: FormatError = FormatError("the public key is not valid Base64");
        const TYPE_MISMATCH: FormatError =
            FormatError("the key type does not agree with the key data");

        const SEPARATORS: [char; 2] = [' ', '\t'];

        let (algorithm, rest) = line.trim().split_once(SEPARATORS).ok_or(MISSING_KEY)?;
        let rest = rest.trim_start_matches(SEPARATORS);
        let (encoded, comment) = rest.split_once(SEPARATORS).unwrap_or((rest, ""));
        let comment = comment.trim();
        let blob = Base64::decode_vec(encoded).map_err(|_| BAD_BASE64)?;
        let key = Self::from_blob(&blob)?;
        if key.algorithm() != algorithm {
            return Err(TYPE_MISMATCH);
        }
        Ok((key, comment))
    }

    pub fn verify(&self, data: &[u8], signature_blob: &[u8]) -> Result<(), SignatureError> {
        let mut reader = Reader::new(signature_blob);
        if reader.str()? != self.algorithm() {
            return Err(SignatureError::WrongAlgorithm);
        }
        match self {
            Self::MlDsa44Ed25519(key) => {
                let signature = reader.fixed_string::<{ composite::SIGNATURE_LENGTH }>()?;
                reader.finish()?;
                Ok(key.verify(data, signature)?)
            }
            Self::Ed25519(key) => {
                let signature = reader.fixed_string()?;
                reader.finish()?;
                verify_ed25519(key, data, signature)
            }
            Self::SkEd25519 { key, application } => {
                let signature = reader.fixed_string()?;
                let flags = reader.u8()?;
                let counter = reader.u32()?;
                reader.finish()?;
                let mut signed = Vec::with_capacity(SK_SIGNED_DATA_LENGTH);
                signed.extend_from_slice(&Sha256::digest(application.as_bytes()));
                signed.push(flags);
                signed.extend_from_slice(&counter.to_be_bytes());
                signed.extend_from_slice(&Sha256::digest(data));
                verify_ed25519(key, &signed, signature)
            }
        }
    }
}

fn verify_ed25519(
    key: &[u8; ED25519_PUBLIC_KEY_LENGTH],
    data: &[u8],
    signature: &[u8; ED25519_SIGNATURE_LENGTH],
) -> Result<(), SignatureError> {
    let key = ed25519_dalek::VerifyingKey::from_bytes(key).map_err(|_| SignatureError::Invalid)?;
    key.verify_strict(data, &ed25519_dalek::Signature::from_bytes(signature))
        .map_err(|_| SignatureError::Invalid)
}

pub fn signature_blob(algorithm: &str, signature: &[u8]) -> Vec<u8> {
    let mut blob = Vec::with_capacity(
        wire::string_length(algorithm.len()) + wire::string_length(signature.len()),
    );
    blob.put_str(algorithm);
    blob.put_string(signature);
    blob
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fingerprint(pub [u8; SHA256_LENGTH]);

impl fmt::Display for Fingerprint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut buffer = [0; 43];
        let encoded = Base64Unpadded::encode(&self.0, &mut buffer).map_err(|_| fmt::Error)?;
        write!(formatter, "SHA256:{encoded}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::composite::CompositeSeed;
    use ed25519_dalek::Signer as _;

    fn ed25519_signing_key() -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[7; 32])
    }

    fn sk_key() -> PublicKey {
        PublicKey::SkEd25519 {
            key: ed25519_signing_key().verifying_key().to_bytes(),
            application: "ssh:".into(),
        }
    }

    fn all_keys() -> [PublicKey; 3] {
        [
            PublicKey::MlDsa44Ed25519(CompositeSeed::generate().unwrap().public_key()),
            sk_key(),
            PublicKey::Ed25519(ed25519_signing_key().verifying_key().to_bytes()),
        ]
    }

    #[test]
    fn blob_round_trip() {
        for key in all_keys() {
            let blob = key.to_blob();
            assert_eq!(blob.len(), key.blob_length());
            assert_eq!(PublicKey::from_blob(&blob).unwrap(), key);
        }
    }

    #[test]
    fn openssh_line_round_trip() {
        for key in all_keys() {
            let line = key.to_openssh_line("user@host");
            assert!(line.starts_with(key.algorithm()));
            let (parsed, comment) = PublicKey::from_openssh_line(&line).unwrap();
            assert_eq!(parsed, key);
            assert_eq!(comment, "user@host");
        }
    }

    #[test]
    fn openssh_line_without_comment() {
        let key = sk_key();
        let line = key.to_openssh_line("");
        assert_eq!(line.split(' ').count(), 2);
        assert_eq!(PublicKey::from_openssh_line(&line).unwrap(), (key, ""));
    }

    #[test]
    fn openssh_line_with_wrong_type_is_an_error() {
        let key = sk_key();
        let line = key
            .to_openssh_line("")
            .replacen(SK_ED25519_ALGORITHM, ED25519_ALGORITHM, 1);
        assert!(PublicKey::from_openssh_line(&line).is_err());
    }

    #[test]
    fn unknown_algorithm_is_an_error() {
        let mut blob = Vec::new();
        blob.put_str("ssh-rsa");
        blob.put_string(&[1]);
        assert_eq!(PublicKey::from_blob(&blob), Err(UNKNOWN_ALGORITHM));
    }

    #[test]
    fn composite_key_with_wrong_length_is_an_error() {
        let mut blob = Vec::new();
        blob.put_str(composite::ALGORITHM);
        blob.put_string(&[0; composite::PUBLIC_KEY_LENGTH - 1]);
        assert!(PublicKey::from_blob(&blob).is_err());
    }

    #[test]
    fn trailing_data_in_blob_is_an_error() {
        let mut blob = sk_key().to_blob();
        blob.push(0);
        assert!(PublicKey::from_blob(&blob).is_err());
    }

    #[test]
    fn fingerprint_has_the_openssh_format() {
        let fingerprint = sk_key().fingerprint().to_string();
        assert!(fingerprint.starts_with("SHA256:"));
        assert_eq!(fingerprint.len(), "SHA256:".len() + 43);
    }

    #[test]
    fn composite_signature_blob_verifies() {
        let seed = CompositeSeed::generate().unwrap();
        let key = PublicKey::MlDsa44Ed25519(seed.public_key());
        let blob = signature_blob(composite::ALGORITHM, &seed.sign(b"data").unwrap()[..]);
        key.verify(b"data", &blob).unwrap();
        assert_eq!(key.verify(b"other", &blob), Err(SignatureError::Invalid));
    }

    #[test]
    fn ed25519_signature_blob_verifies() {
        let signing_key = ed25519_signing_key();
        let key = PublicKey::Ed25519(signing_key.verifying_key().to_bytes());
        let blob = signature_blob(ED25519_ALGORITHM, &signing_key.sign(b"data").to_bytes());
        key.verify(b"data", &blob).unwrap();
        assert_eq!(key.verify(b"other", &blob), Err(SignatureError::Invalid));
    }

    #[test]
    fn sk_signature_blob_verifies() {
        const USER_PRESENT: u8 = 1;
        const COUNTER: u32 = 42;
        let mut signed = Vec::new();
        signed.extend_from_slice(&Sha256::digest(b"ssh:"));
        signed.push(USER_PRESENT);
        signed.extend_from_slice(&COUNTER.to_be_bytes());
        signed.extend_from_slice(&Sha256::digest(b"data"));
        let signature = ed25519_signing_key().sign(&signed).to_bytes();
        let mut blob = signature_blob(SK_ED25519_ALGORITHM, &signature);
        blob.push(USER_PRESENT);
        blob.extend_from_slice(&COUNTER.to_be_bytes());
        let key = sk_key();
        key.verify(b"data", &blob).unwrap();
        assert_eq!(key.verify(b"other", &blob), Err(SignatureError::Invalid));
    }

    #[test]
    fn signature_of_another_algorithm_is_an_error() {
        let blob = signature_blob(ED25519_ALGORITHM, &[0; ED25519_SIGNATURE_LENGTH]);
        assert_eq!(
            sk_key().verify(b"data", &blob),
            Err(SignatureError::WrongAlgorithm)
        );
    }
}
