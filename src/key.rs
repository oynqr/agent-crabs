use std::fmt;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use base64ct::{Base64, Base64Unpadded, Encoding as _};
use sha2::{Digest, Sha256};

use crate::composite::mldsa44_ed25519::Mldsa44Ed25519PublicKey;
use crate::composite::mldsa87_p384::{self, Mldsa87P384PublicKey};
use crate::composite::{self, CompositeError};
use crate::hostkey;
use crate::wire::{self, FormatError, Reader, Writer};

pub const ED25519_ALGORITHM: &str = "ssh-ed25519";
pub(crate) const SK_ED25519_ALGORITHM: &str = "sk-ssh-ed25519@openssh.com";
pub(crate) const ED25519_CERTIFICATE_ALGORITHM: &str = "ssh-ed25519-cert-v01@openssh.com";
pub(crate) const SK_ED25519_CERTIFICATE_ALGORITHM: &str = "sk-ssh-ed25519-cert-v01@openssh.com";
pub(crate) const ECDSA_P256_ALGORITHM: &str = "ecdsa-sha2-nistp256";
pub(crate) const ECDSA_P384_ALGORITHM: &str = "ecdsa-sha2-nistp384";
pub(crate) const ECDSA_P521_ALGORITHM: &str = "ecdsa-sha2-nistp521";
pub(crate) const RSA_ALGORITHM: &str = "ssh-rsa";
pub(crate) const ECDSA_P256_CERTIFICATE_ALGORITHM: &str =
    "ecdsa-sha2-nistp256-cert-v01@openssh.com";
pub(crate) const ECDSA_P384_CERTIFICATE_ALGORITHM: &str =
    "ecdsa-sha2-nistp384-cert-v01@openssh.com";
pub(crate) const ECDSA_P521_CERTIFICATE_ALGORITHM: &str =
    "ecdsa-sha2-nistp521-cert-v01@openssh.com";
pub(crate) const RSA_CERTIFICATE_ALGORITHM: &str = "ssh-rsa-cert-v01@openssh.com";
pub(crate) const COMPOSITE_CERTIFICATE_ALGORITHM: &str = "ssh-mldsa44-ed25519-cert";
pub(crate) const MLDSA87_P384_CERTIFICATE_ALGORITHM: &str = "ssh-mldsa87-p384-cert";
pub(crate) const SK_ECDSA_P256_ALGORITHM: &str = "sk-ecdsa-sha2-nistp256@openssh.com";
pub(crate) const SK_ECDSA_P256_CERTIFICATE_ALGORITHM: &str =
    "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com";
pub const ED25519_PUBLIC_KEY_LENGTH: usize = 32;
pub(crate) const ED25519_SIGNATURE_LENGTH: usize = 64;

const SHA256_LENGTH: usize = 32;
const SK_SIGNED_DATA_LENGTH: usize = SHA256_LENGTH + 1 + size_of::<u32>() + SHA256_LENGTH;
const UNKNOWN_ALGORITHM: FormatError = FormatError("the key algorithm isn't supported");
const CERTIFICATE_NAME_MISMATCH: FormatError =
    FormatError("the certificate type doesn't agree with the type of its key");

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
            Self::WrongAlgorithm => formatter.write_str("the signature algorithm isn't correct"),
            Self::Invalid => formatter.write_str("the signature isn't valid"),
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

pub(crate) fn certificate_base(algorithm: &str) -> Option<&str> {
    match algorithm {
        COMPOSITE_CERTIFICATE_ALGORITHM => Some(composite::mldsa44_ed25519::ALGORITHM),
        MLDSA87_P384_CERTIFICATE_ALGORITHM => Some(mldsa87_p384::ALGORITHM),
        SK_ED25519_CERTIFICATE_ALGORITHM => Some(SK_ED25519_ALGORITHM),
        SK_ECDSA_P256_CERTIFICATE_ALGORITHM => Some(SK_ECDSA_P256_ALGORITHM),
        ED25519_CERTIFICATE_ALGORITHM => Some(ED25519_ALGORITHM),
        ECDSA_P256_CERTIFICATE_ALGORITHM => Some(ECDSA_P256_ALGORITHM),
        ECDSA_P384_CERTIFICATE_ALGORITHM => Some(ECDSA_P384_ALGORITHM),
        ECDSA_P521_CERTIFICATE_ALGORITHM => Some(ECDSA_P521_ALGORITHM),
        RSA_CERTIFICATE_ALGORITHM => Some(RSA_ALGORITHM),
        _ => None,
    }
}

#[derive(Debug, Clone)]
pub struct UserCertificate {
    blob: Box<[u8]>,
    key: PublicKey,
}

impl UserCertificate {
    pub fn parse(blob: &[u8]) -> wire::Result<Self> {
        let key = hostkey::parse_user_certificate(blob)?;
        if Reader::new(blob).str()? != key.certificate_algorithm() {
            return Err(CERTIFICATE_NAME_MISMATCH);
        }
        Ok(Self {
            blob: blob.into(),
            key,
        })
    }

    pub const fn key(&self) -> &PublicKey {
        &self.key
    }
}

impl PartialEq for UserCertificate {
    fn eq(&self, other: &Self) -> bool {
        self.blob == other.blob
    }
}

impl Eq for UserCertificate {}

impl Hash for UserCertificate {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.blob.hash(state);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PublicKey {
    MlDsa44Ed25519(Mldsa44Ed25519PublicKey),
    MlDsa87P384(Mldsa87P384PublicKey),
    SkEd25519 {
        key: [u8; ED25519_PUBLIC_KEY_LENGTH],
        application: Box<str>,
    },
    Ed25519([u8; ED25519_PUBLIC_KEY_LENGTH]),
    Certificate(Arc<UserCertificate>),
}

impl PublicKey {
    pub fn algorithm(&self) -> &'static str {
        match self {
            Self::MlDsa44Ed25519(_) => composite::mldsa44_ed25519::ALGORITHM,
            Self::MlDsa87P384(_) => mldsa87_p384::ALGORITHM,
            Self::SkEd25519 { .. } => SK_ED25519_ALGORITHM,
            Self::Ed25519(_) => ED25519_ALGORITHM,
            Self::Certificate(certificate) => certificate.key.certificate_algorithm(),
        }
    }

    pub(crate) fn certificate_algorithm(&self) -> &'static str {
        match self {
            Self::MlDsa44Ed25519(_) => COMPOSITE_CERTIFICATE_ALGORITHM,
            Self::MlDsa87P384(_) => MLDSA87_P384_CERTIFICATE_ALGORITHM,
            Self::SkEd25519 { .. } => SK_ED25519_CERTIFICATE_ALGORITHM,
            Self::Ed25519(_) => ED25519_CERTIFICATE_ALGORITHM,
            Self::Certificate(certificate) => certificate.key.certificate_algorithm(),
        }
    }

    pub fn plain(&self) -> &Self {
        match self {
            Self::Certificate(certificate) => &certificate.key,
            _ => self,
        }
    }

    pub fn read(reader: &mut Reader<'_>) -> wire::Result<Self> {
        match reader.str()? {
            composite::mldsa44_ed25519::ALGORITHM => Ok(Self::MlDsa44Ed25519(
                Mldsa44Ed25519PublicKey::from_bytes(reader.fixed_string()?),
            )),
            mldsa87_p384::ALGORITHM => Mldsa87P384PublicKey::read(reader).map(Self::MlDsa87P384),
            SK_ED25519_ALGORITHM => Ok(Self::SkEd25519 {
                key: *reader.fixed_string()?,
                application: reader.str()?.into(),
            }),
            ED25519_ALGORITHM => Ok(Self::Ed25519(*reader.fixed_string()?)),
            _ => Err(UNKNOWN_ALGORITHM),
        }
    }

    pub(crate) fn from_blob(blob: &[u8]) -> wire::Result<Self> {
        if Reader::new(blob)
            .str()
            .is_ok_and(|algorithm| certificate_base(algorithm).is_some())
        {
            return UserCertificate::parse(blob)
                .map(|certificate| Self::Certificate(Arc::new(certificate)));
        }
        let mut reader = Reader::new(blob);
        let key = Self::read(&mut reader)?;
        reader.finish()?;
        Ok(key)
    }

    pub(crate) fn blob_length(&self) -> usize {
        let name_length = wire::string_length(self.algorithm().len());
        match self {
            Self::MlDsa44Ed25519(_) => {
                name_length + wire::string_length(composite::mldsa44_ed25519::PUBLIC_KEY_LENGTH)
            }
            Self::MlDsa87P384(_) => {
                name_length + wire::string_length(mldsa87_p384::PUBLIC_KEY_LENGTH)
            }
            Self::SkEd25519 { application, .. } => {
                name_length
                    + wire::string_length(ED25519_PUBLIC_KEY_LENGTH)
                    + wire::string_length(application.len())
            }
            Self::Ed25519(_) => name_length + wire::string_length(ED25519_PUBLIC_KEY_LENGTH),
            Self::Certificate(certificate) => certificate.blob.len(),
        }
    }

    pub(crate) fn write_blob(&self, output: &mut Vec<u8>) {
        match self {
            Self::MlDsa44Ed25519(key) => {
                output.put_str(self.algorithm());
                output.put_string(key.as_bytes());
            }
            Self::MlDsa87P384(key) => {
                output.put_str(self.algorithm());
                output.put_string(key.as_bytes());
            }
            Self::SkEd25519 { key, application } => {
                output.put_str(self.algorithm());
                output.put_string(key);
                output.put_str(application);
            }
            Self::Ed25519(key) => {
                output.put_str(self.algorithm());
                output.put_string(key);
            }
            Self::Certificate(certificate) => output.extend_from_slice(&certificate.blob),
        }
    }

    pub fn to_blob(&self) -> Vec<u8> {
        let mut blob = Vec::with_capacity(self.blob_length());
        self.write_blob(&mut blob);
        blob
    }

    pub fn fingerprint(&self) -> Fingerprint {
        Fingerprint(Sha256::digest(self.plain().to_blob()).into())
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
        const BAD_BASE64: FormatError = FormatError("the public key isn't valid Base64");
        const TYPE_MISMATCH: FormatError =
            FormatError("the key type doesn't agree with the key data");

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

    fn signature_reader<'a>(&self, signature_blob: &'a [u8]) -> Result<Reader<'a>, SignatureError> {
        let mut reader = Reader::new(signature_blob);
        if reader.str()? != self.algorithm() {
            return Err(SignatureError::WrongAlgorithm);
        }
        Ok(reader)
    }

    pub fn verify(&self, data: &[u8], signature_blob: &[u8]) -> Result<(), SignatureError> {
        match self {
            Self::Certificate(certificate) => certificate.key.verify(data, signature_blob),
            Self::MlDsa44Ed25519(key) => {
                let mut reader = self.signature_reader(signature_blob)?;
                let signature =
                    reader.fixed_string::<{ composite::mldsa44_ed25519::SIGNATURE_LENGTH }>()?;
                reader.finish()?;
                Ok(key.verify(data, signature)?)
            }
            Self::MlDsa87P384(key) => {
                let mut reader = self.signature_reader(signature_blob)?;
                let signature = reader.string()?;
                reader.finish()?;
                Ok(key.verify(data, signature)?)
            }
            Self::Ed25519(key) => {
                let mut reader = self.signature_reader(signature_blob)?;
                let signature = reader.fixed_string()?;
                reader.finish()?;
                verify_ed25519(key, data, signature)
            }
            Self::SkEd25519 { key, application } => {
                let mut reader = self.signature_reader(signature_blob)?;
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
    use crate::composite::mldsa44_ed25519::Mldsa44Ed25519Seed;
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
            PublicKey::MlDsa44Ed25519(Mldsa44Ed25519Seed::generate().unwrap().public_key()),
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
        blob.put_str(composite::mldsa44_ed25519::ALGORITHM);
        blob.put_string(&[0; composite::mldsa44_ed25519::PUBLIC_KEY_LENGTH - 1]);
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
        let seed = Mldsa44Ed25519Seed::generate().unwrap();
        let key = PublicKey::MlDsa44Ed25519(seed.public_key());
        let blob = signature_blob(
            composite::mldsa44_ed25519::ALGORITHM,
            &seed.sign(b"data").unwrap()[..],
        );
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

    #[test]
    fn user_certificates_act_as_their_keys() {
        use crate::agent::destination::testing::{CertificateFields, certificate_for, host};
        let user = host(3);
        let authority = host(9);
        let user_fields = CertificateFields {
            host: false,
            ..CertificateFields::default()
        };
        let blob = certificate_for(&user.public_key(), &authority, &user_fields);
        let key = PublicKey::from_blob(&blob).unwrap();
        assert_eq!(key.algorithm(), ED25519_CERTIFICATE_ALGORITHM);
        assert_eq!(key.to_blob(), blob);
        assert_eq!(key.blob_length(), blob.len());
        assert_eq!(key.plain(), &user.public_key());
        assert_eq!(key.fingerprint(), user.public_key().fingerprint());
        let signature = user.sign(b"data");
        assert_eq!(key.verify(b"data", &signature), Ok(()));
        assert_eq!(
            key.verify(b"other", &signature),
            Err(SignatureError::Invalid)
        );
        let line = key.to_openssh_line("user");
        assert!(line.starts_with(ED25519_CERTIFICATE_ALGORITHM));
        assert_eq!(PublicKey::from_openssh_line(&line), Ok((key, "user")));
        let host_certificate = certificate_for(
            &user.public_key(),
            &authority,
            &CertificateFields::default(),
        );
        assert!(PublicKey::from_blob(&host_certificate).is_err());
        let mut forged = blob;
        let signature_end = forged.len() - 1;
        forged[signature_end] ^= 1;
        assert!(PublicKey::from_blob(&forged).is_err());
        let sk = PublicKey::SkEd25519 {
            key: [4; ED25519_PUBLIC_KEY_LENGTH],
            application: "ssh:".into(),
        };
        let sk_certificate =
            PublicKey::from_blob(&certificate_for(&sk, &authority, &user_fields)).unwrap();
        assert_eq!(sk_certificate.algorithm(), SK_ED25519_CERTIFICATE_ALGORITHM);
        assert_eq!(sk_certificate.plain(), &sk);
    }

    #[test]
    fn mldsa87_p384_user_certificates_act_as_their_keys() {
        use crate::agent::destination::testing::{CertificateFields, certificate_named, host};
        use crate::composite::mldsa87_p384::Mldsa87P384Secret;
        let authority = host(9);
        let user_fields = CertificateFields {
            host: false,
            ..CertificateFields::default()
        };
        let secret = Mldsa87P384Secret::from_bytes(&[3; mldsa87_p384::SECRET_LENGTH]).unwrap();
        let key = PublicKey::MlDsa87P384(secret.public_key());
        let blob = certificate_named(
            MLDSA87_P384_CERTIFICATE_ALGORITHM,
            &key,
            &authority,
            &user_fields,
        );
        let certified = PublicKey::from_blob(&blob).unwrap();
        assert_eq!(certified.algorithm(), MLDSA87_P384_CERTIFICATE_ALGORITHM);
        assert_eq!(certified.plain(), &key);
        assert_eq!(certified.fingerprint(), key.fingerprint());
        assert_eq!(certified.blob_length(), blob.len());
        assert_eq!(certified.to_blob(), blob);
        let signature = signature_blob(mldsa87_p384::ALGORITHM, &secret.sign(b"data").unwrap());
        assert_eq!(certified.verify(b"data", &signature), Ok(()));
        assert_eq!(
            certified.verify(b"other", &signature),
            Err(SignatureError::Invalid)
        );
        for alias in [
            COMPOSITE_CERTIFICATE_ALGORITHM,
            "ssh-mldsa87-p384-cert-v01@openssh.com",
        ] {
            let wrong = certificate_named(alias, &key, &authority, &user_fields);
            assert!(PublicKey::from_blob(&wrong).is_err(), "{alias}");
        }
    }

    #[test]
    fn certificates_need_the_name_of_their_key_type() {
        use crate::agent::destination::testing::{CertificateFields, certificate_named, host};
        use crate::composite::mldsa44_ed25519::Mldsa44Ed25519Seed;

        let authority = host(9);
        let user_fields = CertificateFields {
            host: false,
            ..CertificateFields::default()
        };
        let sk = PublicKey::SkEd25519 {
            key: [4; ED25519_PUBLIC_KEY_LENGTH],
            application: "ssh:".into(),
        };
        let composite =
            PublicKey::MlDsa44Ed25519(Mldsa44Ed25519Seed::from_bytes(&[3; 64]).public_key());
        let ed25519 = host(1).public_key();
        for (key, alias) in [
            (&sk, "sk-ssh-ed25519@openssh.com-cert-v01@openssh.com"),
            (&composite, "ssh-mldsa44-ed25519-cert-v01@openssh.com"),
            (&ed25519, COMPOSITE_CERTIFICATE_ALGORITHM),
            (&ed25519, SK_ED25519_CERTIFICATE_ALGORITHM),
            (&sk, ED25519_CERTIFICATE_ALGORITHM),
        ] {
            let blob = certificate_named(alias, key, &authority, &user_fields);
            assert!(PublicKey::from_blob(&blob).is_err(), "{alias}");
            let right =
                certificate_named(key.certificate_algorithm(), key, &authority, &user_fields);
            assert_eq!(PublicKey::from_blob(&right).unwrap().plain(), key);
        }
    }
}
