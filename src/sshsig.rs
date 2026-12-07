use sha2::{Digest, Sha256, Sha512};

use crate::armor;
use crate::key::{PublicKey, SignatureError};
use crate::wire::{self, FormatError, Reader, Writer};

pub(crate) const MAGIC: &[u8] = b"SSHSIG";
pub(crate) const VERSION: u32 = 1;
const ARMOR_LABEL: &str = "SSH SIGNATURE";
const NOT_SSHSIG: FormatError = FormatError("the data isn't an SSH signature");
const UNSUPPORTED_VERSION: FormatError = FormatError("the SSH signature version isn't supported");
const UNKNOWN_HASH: FormatError = FormatError("the hash algorithm isn't supported");
const WRONG_HASH_LENGTH: FormatError = FormatError("the message hash has the wrong length");
const CERTIFICATE_SIGNER: FormatError =
    FormatError("SSH signatures with a certificate aren't supported");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlgorithm {
    Sha256,
    Sha512,
}

impl HashAlgorithm {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Sha512 => "sha512",
        }
    }

    pub(crate) fn from_name(name: &str) -> wire::Result<Self> {
        match name {
            "sha256" => Ok(Self::Sha256),
            "sha512" => Ok(Self::Sha512),
            _ => Err(UNKNOWN_HASH),
        }
    }

    pub(crate) const fn output_length(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha512 => 64,
        }
    }

    pub(crate) fn digest(self, message: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::digest(message).to_vec(),
            Self::Sha512 => Sha512::digest(message).to_vec(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedData<'a> {
    pub namespace: &'a str,
    pub hash_algorithm: HashAlgorithm,
    pub hash: &'a [u8],
}

impl<'a> SignedData<'a> {
    pub fn parse(data: &'a [u8]) -> wire::Result<Self> {
        let mut reader = Reader::new(data);
        if reader.bytes(MAGIC.len()).ok() != Some(MAGIC) {
            return Err(NOT_SSHSIG);
        }
        let namespace = reader.str()?;
        reader.string()?;
        let hash_algorithm = HashAlgorithm::from_name(reader.str()?)?;
        let hash = reader.string()?;
        reader.finish()?;
        if hash.len() != hash_algorithm.output_length() {
            return Err(WRONG_HASH_LENGTH);
        }
        Ok(Self {
            namespace,
            hash_algorithm,
            hash,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut data = Vec::with_capacity(
            MAGIC.len()
                + wire::string_length(self.namespace.len())
                + wire::string_length(0)
                + wire::string_length(self.hash_algorithm.name().len())
                + wire::string_length(self.hash.len()),
        );
        data.put_bytes(MAGIC);
        data.put_str(self.namespace);
        data.put_string(&[]);
        data.put_str(self.hash_algorithm.name());
        data.put_string(self.hash);
        data
    }
}

pub fn signed_data_for_message(
    namespace: &str,
    hash_algorithm: HashAlgorithm,
    message: &[u8],
) -> Vec<u8> {
    SignedData {
        namespace,
        hash_algorithm,
        hash: &hash_algorithm.digest(message),
    }
    .encode()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    pub public_key: PublicKey,
    pub namespace: String,
    pub hash_algorithm: HashAlgorithm,
    pub signature_blob: Vec<u8>,
}

impl Signature {
    pub fn parse(data: &[u8]) -> wire::Result<Self> {
        let mut reader = Reader::new(data);
        if reader.bytes(MAGIC.len()).ok() != Some(MAGIC) {
            return Err(NOT_SSHSIG);
        }
        if reader.u32()? != VERSION {
            return Err(UNSUPPORTED_VERSION);
        }
        let public_key = PublicKey::from_blob(reader.string()?)?;
        if matches!(public_key, PublicKey::Certificate(_)) {
            return Err(CERTIFICATE_SIGNER);
        }
        let namespace = reader.str()?.to_owned();
        reader.string()?;
        let hash_algorithm = HashAlgorithm::from_name(reader.str()?)?;
        let signature_blob = reader.string()?.to_vec();
        reader.finish()?;
        Ok(Self {
            public_key,
            namespace,
            hash_algorithm,
            signature_blob,
        })
    }

    pub fn from_armored(text: &str) -> wire::Result<Self> {
        Self::parse(&armor::decode(text, ARMOR_LABEL)?)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut data = Vec::new();
        data.put_bytes(MAGIC);
        data.put_u32(VERSION);
        data.put_string(&self.public_key.to_blob());
        data.put_str(&self.namespace);
        data.put_string(&[]);
        data.put_str(self.hash_algorithm.name());
        data.put_string(&self.signature_blob);
        data
    }

    pub fn to_armored(&self) -> String {
        armor::encode(&self.encode(), ARMOR_LABEL)
    }

    pub fn verify(&self, message: &[u8], namespace: &str) -> Result<(), SignatureError> {
        if self.namespace != namespace {
            return Err(SignatureError::Invalid);
        }
        let signed = signed_data_for_message(namespace, self.hash_algorithm, message);
        self.public_key.verify(&signed, &self.signature_blob)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::composite::mldsa44_ed25519::Mldsa44Ed25519Seed;
    use crate::composite::{self};
    use crate::key::signature_blob;

    fn signature_for(seed: &Mldsa44Ed25519Seed, message: &[u8]) -> Signature {
        let signed = signed_data_for_message("file", HashAlgorithm::Sha512, message);
        Signature {
            public_key: PublicKey::MlDsa44Ed25519(seed.public_key()),
            namespace: "file".to_owned(),
            hash_algorithm: HashAlgorithm::Sha512,
            signature_blob: signature_blob(
                composite::mldsa44_ed25519::ALGORITHM,
                &seed.sign(&signed).unwrap()[..],
            ),
        }
    }

    #[test]
    fn signed_data_round_trip() {
        let encoded = signed_data_for_message("git", HashAlgorithm::Sha256, b"commit");
        let parsed = SignedData::parse(&encoded).unwrap();
        assert_eq!(parsed.namespace, "git");
        assert_eq!(parsed.hash_algorithm, HashAlgorithm::Sha256);
        assert_eq!(parsed.hash, &Sha256::digest(b"commit")[..]);
        assert_eq!(parsed.encode(), encoded);
    }

    #[test]
    fn signed_data_without_magic_is_an_error() {
        assert_eq!(SignedData::parse(b"SSHSIX"), Err(NOT_SSHSIG));
        assert_eq!(SignedData::parse(b""), Err(NOT_SSHSIG));
    }

    #[test]
    fn signed_data_with_wrong_hash_length_is_an_error() {
        let data = SignedData {
            namespace: "git",
            hash_algorithm: HashAlgorithm::Sha512,
            hash: &[0; 32],
        }
        .encode();
        assert_eq!(SignedData::parse(&data), Err(WRONG_HASH_LENGTH));
    }

    #[test]
    fn signed_data_with_unknown_hash_is_an_error() {
        let mut data = Vec::new();
        data.put_bytes(MAGIC);
        data.put_str("git");
        data.put_string(&[]);
        data.put_str("md5");
        data.put_string(&[0; 16]);
        assert_eq!(SignedData::parse(&data), Err(UNKNOWN_HASH));
    }

    #[test]
    fn armored_signature_round_trip_and_verification() {
        let seed = Mldsa44Ed25519Seed::generate().unwrap();
        let signature = signature_for(&seed, b"message");
        let armored = signature.to_armored();
        let parsed = Signature::from_armored(&armored).unwrap();
        assert_eq!(parsed, signature);
        parsed.verify(b"message", "file").unwrap();
        assert!(parsed.verify(b"other", "file").is_err());
        assert!(parsed.verify(b"message", "git").is_err());
    }

    #[test]
    fn signature_with_other_version_is_an_error() {
        let seed = Mldsa44Ed25519Seed::generate().unwrap();
        let mut data = signature_for(&seed, b"message").encode();
        data[MAGIC.len() + 3] = 2;
        assert_eq!(Signature::parse(&data), Err(UNSUPPORTED_VERSION));
    }

    #[test]
    fn signatures_with_a_certificate_are_refused() {
        use crate::agent::destination::testing::{CertificateFields, certificate_for, host};

        let seed = Mldsa44Ed25519Seed::from_bytes(&[5; 64]);
        let mut signature = signature_for(&seed, b"message");
        let certificate = certificate_for(
            &signature.public_key,
            &host(9),
            &CertificateFields {
                host: false,
                ..CertificateFields::default()
            },
        );
        signature.public_key = PublicKey::from_blob(&certificate).unwrap();
        assert_eq!(
            Signature::parse(&signature.encode()).map(drop),
            Err(CERTIFICATE_SIGNER)
        );
    }
}
