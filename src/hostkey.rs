use p256::ecdsa::signature::Verifier as _;
use rsa::BoxedUint;
use rsa::pkcs1v15;
use rsa::traits::PublicKeyParts as _;
use std::ops::Range;

use sha2::{Digest as _, Sha256, Sha512};

use crate::composite::mldsa87_p384::{self, Mldsa87P384PublicKey};
use crate::composite::{self, CompositePublicKey};
use crate::key::{
    ED25519_ALGORITHM, ED25519_PUBLIC_KEY_LENGTH, Fingerprint, PublicKey, SK_ED25519_ALGORITHM,
    SK_ED25519_CERTIFICATE_ALGORITHM, SignatureError,
};
use crate::pattern;
use crate::wire::{self, FormatError, Reader, Result, fixed_number, unsigned_number};

pub(crate) const ECDSA_P256_ALGORITHM: &str = "ecdsa-sha2-nistp256";
pub(crate) const ECDSA_P384_ALGORITHM: &str = "ecdsa-sha2-nistp384";
pub(crate) const ECDSA_P521_ALGORITHM: &str = "ecdsa-sha2-nistp521";
pub(crate) const RSA_ALGORITHM: &str = "ssh-rsa";
pub(crate) const RSA_SHA256_ALGORITHM: &str = "rsa-sha2-256";
pub const RSA_SHA512_ALGORITHM: &str = "rsa-sha2-512";
#[cfg(test)]
pub(crate) const CERTIFICATE_SUFFIX: &str = "-cert-v01@openssh.com";
pub(crate) const ED25519_HOST_CERTIFICATE_ALGORITHM: &str = "ssh-ed25519-cert-v01@openssh.com";
pub(crate) const ECDSA_P256_CERTIFICATE_ALGORITHM: &str =
    "ecdsa-sha2-nistp256-cert-v01@openssh.com";
pub(crate) const ECDSA_P384_CERTIFICATE_ALGORITHM: &str =
    "ecdsa-sha2-nistp384-cert-v01@openssh.com";
pub(crate) const ECDSA_P521_CERTIFICATE_ALGORITHM: &str =
    "ecdsa-sha2-nistp521-cert-v01@openssh.com";
pub(crate) const RSA_CERTIFICATE_ALGORITHM: &str = "ssh-rsa-cert-v01@openssh.com";
pub(crate) const COMPOSITE_CERTIFICATE_ALGORITHM: &str = "ssh-mldsa44-ed25519-cert";
pub(crate) const MLDSA87_P384_CERTIFICATE_ALGORITHM: &str = "ssh-mldsa87-p384-cert";
pub(crate) const MINIMUM_RSA_BITS: usize = 1024;
pub(crate) const MAXIMUM_RSA_BITS: usize = 16384;
pub(crate) const SK_ECDSA_P256_ALGORITHM: &str = "sk-ecdsa-sha2-nistp256@openssh.com";
pub(crate) const SK_ECDSA_P256_CERTIFICATE_ALGORITHM: &str =
    "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com";
pub(crate) const USER_CERTIFICATE: u32 = 1;
pub(crate) const HOST_CERTIFICATE: u32 = 2;
pub(crate) const MAXIMUM_PRINCIPALS: usize = 256;

const P256_FIELD_LENGTH: usize = 32;
const P384_FIELD_LENGTH: usize = 48;
const P521_FIELD_LENGTH: usize = 66;
const U64_LENGTH: usize = 8;
const BITS_PER_BYTE: usize = 8;
const MAXIMUM_RSA_SIGNATURE_LENGTH: usize = MAXIMUM_RSA_BITS / BITS_PER_BYTE;
const UNCOMPRESSED_POINT: u8 = 0x04;
const SHA256_LENGTH: usize = 32;
const SK_FLAGS_LENGTH: usize = 1;
const SK_COUNTER_LENGTH: usize = 4;
const SK_SIGNED_DATA_LENGTH: usize =
    SHA256_LENGTH + SK_FLAGS_LENGTH + SK_COUNTER_LENGTH + SHA256_LENGTH;

const UNKNOWN_TYPE: FormatError = FormatError("the host key type isn't supported");
const WRONG_CURVE: FormatError = FormatError("the curve name doesn't agree with the key type");
const BAD_POINT: FormatError = FormatError("the host key isn't a valid curve point");
const BAD_RSA_KEY: FormatError = FormatError("the RSA host key isn't valid");
const NESTED_CERTIFICATE: FormatError = FormatError("a certificate authority is a certificate");
const UNKNOWN_CERTIFICATE_TYPE: FormatError = FormatError("the certificate type isn't known");
const TOO_MANY_PRINCIPALS: FormatError = FormatError("the certificate has too many principals");
const BAD_PRINCIPAL: FormatError = FormatError("a certificate principal isn't valid");
const BAD_KEY_ID: FormatError = FormatError("the certificate key identifier isn't valid");
const NOT_USER_CERTIFICATE: FormatError =
    FormatError("the key isn't a user certificate of a supported key type");
const BAD_CERTIFICATE_SIGNATURE: FormatError = FormatError("the certificate signature isn't valid");

#[derive(Debug, Clone)]
enum Plain {
    Ssh(PublicKey),
    P256(p256::ecdsa::VerifyingKey),
    P384(p384::ecdsa::VerifyingKey),
    P521(p521::ecdsa::VerifyingKey),
    Rsa(rsa::PublicKey),
    SkP256 {
        key: p256::ecdsa::VerifyingKey,
        application: Box<str>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Host,
    User,
    Authority,
}

#[derive(Debug, Clone)]
pub struct HostKey {
    blob: Box<[u8]>,
    key: Plain,
    certificate: Option<Certificate>,
    fingerprint: Fingerprint,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certificate {
    kind: u32,
    valid_after: u64,
    valid_before: u64,
    principals: Range<usize>,
    authority: Range<usize>,
    critical_options: bool,
}

impl Certificate {
    pub fn authority<'a>(&self, blob: &'a [u8]) -> &'a [u8] {
        blob.get(self.authority.clone()).unwrap_or_default()
    }

    pub fn permits_host(&self, blob: &[u8], hostname: &str, now: u64) -> bool {
        if self.kind != HOST_CERTIFICATE
            || now < self.valid_after
            || now >= self.valid_before
            || self.critical_options
        {
            return false;
        }
        let mut principals = Reader::new(blob.get(self.principals.clone()).unwrap_or_default());
        while let Ok(principal) = principals.str() {
            if pattern::is_match(hostname, principal) {
                return true;
            }
        }
        false
    }
}

fn plain_digest(base: &str, fields: &[u8]) -> Fingerprint {
    let name_length = u32::try_from(base.len()).expect("an algorithm name is short");
    Fingerprint(
        Sha256::new()
            .chain_update(name_length.to_be_bytes())
            .chain_update(base.as_bytes())
            .chain_update(fields)
            .finalize()
            .into(),
    )
}

fn consumed(blob: &[u8], reader: &Reader<'_>) -> usize {
    blob.len() - reader.remaining().len()
}

fn certificate_key_fields(blob: &[u8]) -> Option<(&str, &[u8])> {
    let mut reader = Reader::new(blob);
    let base = certificate_base(reader.str().ok()?)?;
    reader.string().ok()?;
    let start = consumed(blob, &reader);
    read_plain(base, &mut reader, Role::Host).ok()?;
    Some((base, &blob[start..consumed(blob, &reader)]))
}

pub fn plain_fingerprint(blob: &[u8]) -> Fingerprint {
    certificate_key_fields(blob).map_or_else(
        || Fingerprint(Sha256::digest(blob).into()),
        |(base, fields)| plain_digest(base, fields),
    )
}

fn read_u64(reader: &mut Reader<'_>) -> Result<u64> {
    Ok(u64::from_be_bytes(*reader.array::<U64_LENGTH>()?))
}

fn read_curve<K>(
    reader: &mut Reader<'_>,
    curve: &str,
    field_length: usize,
    parse: impl FnOnce(&[u8]) -> Option<K>,
) -> Result<K> {
    if reader.str()? != curve {
        return Err(WRONG_CURVE);
    }
    let point = reader.string()?;
    if point.len() != 1 + 2 * field_length || point[0] != UNCOMPRESSED_POINT {
        return Err(BAD_POINT);
    }
    parse(point).ok_or(BAD_POINT)
}

fn read_plain(algorithm: &str, reader: &mut Reader<'_>, role: Role) -> Result<Plain> {
    match algorithm {
        SK_ED25519_ALGORITHM if role != Role::Host => {
            let key: [u8; ED25519_PUBLIC_KEY_LENGTH] = *reader.fixed_string()?;
            Ok(Plain::Ssh(PublicKey::SkEd25519 {
                key,
                application: reader.str()?.into(),
            }))
        }
        SK_ECDSA_P256_ALGORITHM if role == Role::Authority => {
            let key = read_curve(reader, "nistp256", P256_FIELD_LENGTH, |point| {
                p256::ecdsa::VerifyingKey::from_sec1_bytes(point).ok()
            })?;
            Ok(Plain::SkP256 {
                key,
                application: reader.str()?.into(),
            })
        }
        ED25519_ALGORITHM => Ok(Plain::Ssh(PublicKey::Ed25519(*reader.fixed_string()?))),
        composite::ALGORITHM => Ok(Plain::Ssh(PublicKey::MlDsa44Ed25519(
            CompositePublicKey::from_bytes(reader.fixed_string()?),
        ))),
        mldsa87_p384::ALGORITHM => Ok(Plain::Ssh(PublicKey::MlDsa87P384(
            Mldsa87P384PublicKey::read(reader)?,
        ))),
        ECDSA_P256_ALGORITHM => read_curve(reader, "nistp256", P256_FIELD_LENGTH, |point| {
            p256::ecdsa::VerifyingKey::from_sec1_bytes(point).ok()
        })
        .map(Plain::P256),
        ECDSA_P384_ALGORITHM => read_curve(reader, "nistp384", P384_FIELD_LENGTH, |point| {
            p384::ecdsa::VerifyingKey::from_sec1_bytes(point).ok()
        })
        .map(Plain::P384),
        ECDSA_P521_ALGORITHM => read_curve(reader, "nistp521", P521_FIELD_LENGTH, |point| {
            p521::ecdsa::VerifyingKey::from_sec1_bytes(point).ok()
        })
        .map(Plain::P521),
        RSA_ALGORITHM => {
            let exponent = BoxedUint::from_be_slice_vartime(unsigned_number(reader.string()?)?);
            let modulus = BoxedUint::from_be_slice_vartime(unsigned_number(reader.string()?)?);
            rsa::PublicKey::new_with_size_limits(
                modulus,
                exponent,
                MINIMUM_RSA_BITS..=MAXIMUM_RSA_BITS,
            )
            .map(Plain::Rsa)
            .map_err(|_| BAD_RSA_KEY)
        }
        _ => Err(UNKNOWN_TYPE),
    }
}

pub(crate) fn certificate_base(algorithm: &str) -> Option<&str> {
    match algorithm {
        COMPOSITE_CERTIFICATE_ALGORITHM => Some(composite::ALGORITHM),
        MLDSA87_P384_CERTIFICATE_ALGORITHM => Some(mldsa87_p384::ALGORITHM),
        SK_ED25519_CERTIFICATE_ALGORITHM => Some(SK_ED25519_ALGORITHM),
        SK_ECDSA_P256_CERTIFICATE_ALGORITHM => Some(SK_ECDSA_P256_ALGORITHM),
        ED25519_HOST_CERTIFICATE_ALGORITHM => Some(ED25519_ALGORITHM),
        ECDSA_P256_CERTIFICATE_ALGORITHM => Some(ECDSA_P256_ALGORITHM),
        ECDSA_P384_CERTIFICATE_ALGORITHM => Some(ECDSA_P384_ALGORITHM),
        ECDSA_P521_CERTIFICATE_ALGORITHM => Some(ECDSA_P521_ALGORITHM),
        RSA_CERTIFICATE_ALGORITHM => Some(RSA_ALGORITHM),
        _ => None,
    }
}

fn ecdsa_scalars<const N: usize>(signature: &[u8]) -> Result<Vec<u8>> {
    let mut reader = Reader::new(signature);
    let r = fixed_number::<N>(reader.string()?)?;
    let s = fixed_number::<N>(reader.string()?)?;
    reader.finish()?;
    let mut scalars = Vec::with_capacity(2 * N);
    scalars.extend_from_slice(&r);
    scalars.extend_from_slice(&s);
    Ok(scalars)
}

fn verify_rsa(
    key: &rsa::PublicKey,
    algorithm: &str,
    data: &[u8],
    signature: &[u8],
) -> std::result::Result<(), SignatureError> {
    let size = key.size();
    if signature.len() > size {
        return Err(SignatureError::Invalid);
    }
    let mut padded = vec![0; size];
    padded[size - signature.len()..].copy_from_slice(signature);
    let signature =
        pkcs1v15::Signature::from_bytes_with_max_len(&padded, MAXIMUM_RSA_SIGNATURE_LENGTH)
            .map_err(|_| SignatureError::Invalid)?;
    let verified = match algorithm {
        RSA_SHA256_ALGORITHM => {
            pkcs1v15::VerifyingKey::<Sha256>::new(key.clone()).verify(data, &signature)
        }
        RSA_SHA512_ALGORITHM => {
            pkcs1v15::VerifyingKey::<Sha512>::new(key.clone()).verify(data, &signature)
        }
        _ => return Err(SignatureError::WrongAlgorithm),
    };
    verified.map_err(|_| SignatureError::Invalid)
}

fn verify_sk_p256(
    key: &p256::ecdsa::VerifyingKey,
    application: &str,
    data: &[u8],
    signature_blob: &[u8],
) -> std::result::Result<(), SignatureError> {
    let mut reader = Reader::new(signature_blob);
    if reader.str()? != SK_ECDSA_P256_ALGORITHM {
        return Err(SignatureError::WrongAlgorithm);
    }
    let signature = reader.string()?;
    let flags = reader.u8()?;
    let counter = reader.u32()?;
    reader.finish()?;
    let scalars = ecdsa_scalars::<P256_FIELD_LENGTH>(signature)?;
    let signature =
        p256::ecdsa::Signature::from_slice(&scalars).map_err(|_| SignatureError::Invalid)?;
    let mut signed = Vec::with_capacity(SK_SIGNED_DATA_LENGTH);
    signed.extend_from_slice(&Sha256::digest(application.as_bytes()));
    signed.push(flags);
    signed.extend_from_slice(&counter.to_be_bytes());
    signed.extend_from_slice(&Sha256::digest(data));
    key.verify(&signed, &signature)
        .map_err(|_| SignatureError::Invalid)
}

fn is_c_string(text: &[u8]) -> bool {
    text.iter()
        .position(|byte| *byte == 0)
        .is_none_or(|position| position + 1 == text.len())
}

fn check_principals(principals: &[u8]) -> Result<()> {
    let mut reader = Reader::new(principals);
    let mut count = 0;
    while !reader.remaining().is_empty() {
        if count >= MAXIMUM_PRINCIPALS {
            return Err(TOO_MANY_PRINCIPALS);
        }
        if !is_c_string(reader.string()?) {
            return Err(BAD_PRINCIPAL);
        }
        count += 1;
    }
    Ok(())
}

fn check_options(options: &[u8]) -> Result<()> {
    let mut reader = Reader::new(options);
    while !reader.remaining().is_empty() {
        reader.string()?;
        reader.string()?;
    }
    Ok(())
}

pub(crate) fn check_authority(blob: &[u8]) -> Result<()> {
    parse_authority(blob).map(drop)
}

fn parse_authority(blob: &[u8]) -> Result<Plain> {
    let mut reader = Reader::new(blob);
    let algorithm = reader.str()?;
    if certificate_base(algorithm).is_some() {
        return Err(NESTED_CERTIFICATE);
    }
    let key = read_plain(algorithm, &mut reader, Role::Authority)?;
    reader.finish()?;
    Ok(key)
}

impl Plain {
    fn verify(
        &self,
        data: &[u8],
        signature_blob: &[u8],
    ) -> std::result::Result<(), SignatureError> {
        match self {
            Self::Ssh(key) => return key.verify(data, signature_blob),
            Self::SkP256 { key, application } => {
                return verify_sk_p256(key, application, data, signature_blob);
            }
            Self::P256(_) | Self::P384(_) | Self::P521(_) | Self::Rsa(_) => {}
        }
        let mut reader = Reader::new(signature_blob);
        let algorithm = reader.str()?;
        let signature = reader.string()?;
        reader.finish()?;
        let invalid = |_| SignatureError::Invalid;
        match self {
            Self::P256(key) if algorithm == ECDSA_P256_ALGORITHM => {
                let scalars = ecdsa_scalars::<P256_FIELD_LENGTH>(signature)?;
                let signature = p256::ecdsa::Signature::from_slice(&scalars).map_err(invalid)?;
                key.verify(data, &signature).map_err(invalid)
            }
            Self::P384(key) if algorithm == ECDSA_P384_ALGORITHM => {
                let scalars = ecdsa_scalars::<P384_FIELD_LENGTH>(signature)?;
                let signature = p384::ecdsa::Signature::from_slice(&scalars).map_err(invalid)?;
                key.verify(data, &signature).map_err(invalid)
            }
            Self::P521(key) if algorithm == ECDSA_P521_ALGORITHM => {
                let scalars = ecdsa_scalars::<P521_FIELD_LENGTH>(signature)?;
                let signature = p521::ecdsa::Signature::from_slice(&scalars).map_err(invalid)?;
                key.verify(data, &signature).map_err(invalid)
            }
            Self::Rsa(key) => verify_rsa(key, algorithm, data, signature),
            Self::Ssh(_) | Self::SkP256 { .. } | Self::P256(_) | Self::P384(_) | Self::P521(_) => {
                Err(SignatureError::WrongAlgorithm)
            }
        }
    }
}

pub fn parse_user_certificate(blob: &[u8]) -> Result<PublicKey> {
    let parsed = HostKey::parse_as(blob, Role::User)?;
    match (parsed.key, parsed.certificate) {
        (Plain::Ssh(key), Some(certificate)) if certificate.kind == USER_CERTIFICATE => Ok(key),
        _ => Err(NOT_USER_CERTIFICATE),
    }
}

impl HostKey {
    pub fn parse(blob: &[u8]) -> Result<Self> {
        Self::parse_as(blob, Role::Host)
    }

    fn parse_as(blob: &[u8], role: Role) -> Result<Self> {
        let mut reader = Reader::new(blob);
        let algorithm = reader.str()?;
        let Some(base) = certificate_base(algorithm) else {
            let key = read_plain(algorithm, &mut reader, role)?;
            reader.finish()?;
            return Ok(Self {
                blob: blob.into(),
                key,
                certificate: None,
                fingerprint: Fingerprint(Sha256::digest(blob).into()),
            });
        };
        reader.string()?;
        let fields_start = consumed(blob, &reader);
        let key = read_plain(base, &mut reader, role)?;
        let fingerprint = plain_digest(base, &blob[fields_start..consumed(blob, &reader)]);
        read_u64(&mut reader)?;
        let certificate_type = reader.u32()?;
        if ![USER_CERTIFICATE, HOST_CERTIFICATE].contains(&certificate_type) {
            return Err(UNKNOWN_CERTIFICATE_TYPE);
        }
        if !is_c_string(reader.string()?) {
            return Err(BAD_KEY_ID);
        }
        let principals_start = consumed(blob, &reader) + wire::string_length(0);
        let principals = reader.string()?;
        check_principals(principals)?;
        let valid_after = read_u64(&mut reader)?;
        let valid_before = read_u64(&mut reader)?;
        let critical_options = reader.string()?;
        check_options(critical_options)?;
        check_options(reader.string()?)?;
        reader.string()?;
        let authority_start = consumed(blob, &reader) + wire::string_length(0);
        let authority_blob = reader.string()?;
        let signed_length = consumed(blob, &reader);
        let signature = reader.string()?;
        reader.finish()?;
        let authority = parse_authority(authority_blob)?;
        authority
            .verify(&blob[..signed_length], signature)
            .map_err(|_| BAD_CERTIFICATE_SIGNATURE)?;
        Ok(Self {
            blob: blob.into(),
            key,
            certificate: Some(Certificate {
                kind: certificate_type,
                valid_after,
                valid_before,
                principals: principals_start..principals_start + principals.len(),
                authority: authority_start..authority_start + authority_blob.len(),
                critical_options: !critical_options.is_empty(),
            }),
            fingerprint,
        })
    }

    pub fn blob(&self) -> &[u8] {
        &self.blob
    }

    pub fn certificate_authority(&self) -> Option<&[u8]> {
        self.certificate
            .as_ref()
            .map(|certificate| certificate.authority(&self.blob))
    }

    pub const fn certificate(&self) -> Option<&Certificate> {
        self.certificate.as_ref()
    }

    pub const fn fingerprint(&self) -> Fingerprint {
        self.fingerprint
    }

    pub fn verify(
        &self,
        data: &[u8],
        signature_blob: &[u8],
    ) -> std::result::Result<(), SignatureError> {
        self.key.verify(data, signature_blob)
    }
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::Signer as _;
    use rsa::signature::SignatureEncoding as _;

    use super::*;
    use crate::composite::CompositeSeed;
    use crate::composite::mldsa87_p384::Mldsa87P384Secret;
    use crate::key::signature_blob;
    use crate::wire::{NEGATIVE_NUMBER, NEGATIVE_SIGN_BIT, Writer as _};

    const SESSION_ID: &[u8] = &[0x42; 32];
    const RSA_TEST_BITS: usize = 2048;
    const HOST_CERTIFICATE_TYPE: u32 = 2;

    fn mpint(bytes: &[u8]) -> Vec<u8> {
        let start = bytes
            .iter()
            .position(|byte| *byte != 0)
            .unwrap_or(bytes.len());
        let mut number = Vec::new();
        if bytes
            .get(start)
            .is_some_and(|first| first & NEGATIVE_SIGN_BIT != 0)
        {
            number.push(0);
        }
        number.extend_from_slice(&bytes[start..]);
        number
    }

    fn ecdsa_signature(algorithm: &str, r: &[u8], s: &[u8]) -> Vec<u8> {
        let mut inner = Vec::new();
        inner.put_string(&mpint(r));
        inner.put_string(&mpint(s));
        signature_blob(algorithm, &inner)
    }

    type SignFunction = Box<dyn Fn(&[u8]) -> Vec<u8>>;

    struct TestKey {
        blob: Vec<u8>,
        sign: SignFunction,
    }

    fn ed25519_key(seed: u8) -> TestKey {
        let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        TestKey {
            blob: PublicKey::Ed25519(key.verifying_key().to_bytes()).to_blob(),
            sign: Box::new(move |data| {
                signature_blob(ED25519_ALGORITHM, &key.sign(data).to_bytes())
            }),
        }
    }

    fn composite_key() -> TestKey {
        let seed = CompositeSeed::from_bytes(&[5; 64]);
        TestKey {
            blob: PublicKey::MlDsa44Ed25519(seed.public_key()).to_blob(),
            sign: Box::new(move |data| {
                let signing_key = seed.signing_key();
                signature_blob(composite::ALGORITHM, &signing_key.sign(data).unwrap()[..])
            }),
        }
    }

    fn mldsa87_p384_key() -> TestKey {
        let secret = Mldsa87P384Secret::from_bytes(&[5; mldsa87_p384::SECRET_LENGTH]).unwrap();
        TestKey {
            blob: PublicKey::MlDsa87P384(secret.public_key()).to_blob(),
            sign: Box::new(move |data| {
                signature_blob(mldsa87_p384::ALGORITHM, &secret.sign(data).unwrap())
            }),
        }
    }

    #[test]
    fn mldsa87_p384_host_keys_and_certificates_are_verified() {
        let host = mldsa87_p384_key();
        check(&host);
        let authority = ed25519_key(2);
        let blob = certificate(MLDSA87_P384_CERTIFICATE_ALGORITHM, &host.blob, &authority);
        let certified = HostKey::parse(&blob).unwrap();
        let signature = (host.sign)(SESSION_ID);
        assert_eq!(certified.verify(SESSION_ID, &signature), Ok(()));
        assert!(certified.verify(b"other session", &signature).is_err());
        let expected = Fingerprint(Sha256::digest(&host.blob).into());
        assert_eq!(certified.fingerprint(), expected);
        assert_eq!(plain_fingerprint(&blob), expected);

        let wrong_name = certificate(COMPOSITE_CERTIFICATE_ALGORITHM, &host.blob, &authority);
        assert!(HostKey::parse(&wrong_name).is_err());
    }

    fn curve_blob(algorithm: &str, curve: &str, point: &[u8]) -> Vec<u8> {
        let mut blob = Vec::new();
        blob.put_str(algorithm);
        blob.put_str(curve);
        blob.put_string(point);
        blob
    }

    fn p256_key() -> TestKey {
        let key = p256::ecdsa::SigningKey::from_slice(&[3; 32]).unwrap();
        let point = key.verifying_key().to_sec1_bytes();
        TestKey {
            blob: curve_blob(ECDSA_P256_ALGORITHM, "nistp256", &point),
            sign: Box::new(move |data| {
                let signature: p256::ecdsa::Signature = key.sign(data);
                let (r, s) = signature.split_bytes();
                ecdsa_signature(ECDSA_P256_ALGORITHM, &r, &s)
            }),
        }
    }

    fn p384_key() -> TestKey {
        let key = p384::ecdsa::SigningKey::from_slice(&[3; 48]).unwrap();
        let point = key.verifying_key().to_sec1_bytes();
        TestKey {
            blob: curve_blob(ECDSA_P384_ALGORITHM, "nistp384", &point),
            sign: Box::new(move |data| {
                let signature: p384::ecdsa::Signature = key.sign(data);
                let (r, s) = signature.split_bytes();
                ecdsa_signature(ECDSA_P384_ALGORITHM, &r, &s)
            }),
        }
    }

    fn p521_key() -> TestKey {
        let mut secret = [3; P521_FIELD_LENGTH];
        secret[0] = 1;
        let key = p521::ecdsa::SigningKey::from_slice(&secret).unwrap();
        let point = p521::ecdsa::VerifyingKey::from(&key).to_sec1_bytes();
        TestKey {
            blob: curve_blob(ECDSA_P521_ALGORITHM, "nistp521", &point),
            sign: Box::new(move |data| {
                let signature: p521::ecdsa::Signature = key.sign(data);
                let (r, s) = signature.split_bytes();
                ecdsa_signature(ECDSA_P521_ALGORITHM, &r, &s)
            }),
        }
    }

    fn rsa_key(algorithm: &'static str) -> TestKey {
        let mut random = getrandom::SysRng;
        let private = rsa::PrivateKey::new(&mut random, RSA_TEST_BITS).unwrap();
        let public = private.to_public_key();
        let mut blob = Vec::new();
        blob.put_str(RSA_ALGORITHM);
        blob.put_string(&mpint(&public.e().to_be_bytes()));
        blob.put_string(&mpint(&public.n().to_be_bytes()));
        TestKey {
            blob,
            sign: Box::new(move |data| {
                let signature = match algorithm {
                    RSA_SHA256_ALGORITHM => pkcs1v15::SigningKey::<Sha256>::new(private.clone())
                        .sign(data)
                        .to_vec(),
                    _ => pkcs1v15::SigningKey::<Sha512>::new(private.clone())
                        .sign(data)
                        .to_vec(),
                };
                signature_blob(algorithm, &signature)
            }),
        }
    }

    fn check(key: &TestKey) {
        let host_key = HostKey::parse(&key.blob).unwrap();
        assert_eq!(host_key.blob(), &key.blob[..]);
        assert_eq!(host_key.certificate_authority(), None);
        let signature = (key.sign)(SESSION_ID);
        assert_eq!(host_key.verify(SESSION_ID, &signature), Ok(()));
        assert!(host_key.verify(b"other session", &signature).is_err());
    }

    #[test]
    fn every_host_key_algorithm_is_verified() {
        check(&ed25519_key(1));
        check(&composite_key());
        check(&p256_key());
        check(&p384_key());
        check(&p521_key());
        check(&rsa_key(RSA_SHA256_ALGORITHM));
        check(&rsa_key(RSA_SHA512_ALGORITHM));
    }

    #[test]
    fn sha1_rsa_signatures_and_wrong_algorithms_are_refused() {
        let rsa = rsa_key(RSA_SHA256_ALGORITHM);
        let host_key = HostKey::parse(&rsa.blob).unwrap();
        let signature = (rsa.sign)(SESSION_ID);
        let mut reader = Reader::new(&signature);
        reader.str().unwrap();
        let raw = reader.string().unwrap();
        assert_eq!(
            host_key.verify(SESSION_ID, &signature_blob(RSA_ALGORITHM, raw)),
            Err(SignatureError::WrongAlgorithm)
        );
        let p256 = p256_key();
        let p256_host = HostKey::parse(&p256.blob).unwrap();
        let p384_signature = (p384_key().sign)(SESSION_ID);
        assert_eq!(
            p256_host.verify(SESSION_ID, &p384_signature),
            Err(SignatureError::WrongAlgorithm)
        );
    }

    #[test]
    fn bad_host_keys_are_refused() {
        let mut wrong_curve = curve_blob(ECDSA_P256_ALGORITHM, "nistp384", &[4; 65]);
        assert_eq!(HostKey::parse(&wrong_curve).err(), Some(WRONG_CURVE));
        wrong_curve = curve_blob(ECDSA_P256_ALGORITHM, "nistp256", &[4; 65]);
        assert_eq!(HostKey::parse(&wrong_curve).err(), Some(BAD_POINT));
        let mut small_rsa = Vec::new();
        small_rsa.put_str(RSA_ALGORITHM);
        small_rsa.put_string(&[1, 0, 1]);
        small_rsa.put_string(&[0x7f; 64]);
        assert_eq!(HostKey::parse(&small_rsa).err(), Some(BAD_RSA_KEY));
        let mut negative = Vec::new();
        negative.put_str(RSA_ALGORITHM);
        negative.put_string(&[0x80]);
        assert_eq!(HostKey::parse(&negative).err(), Some(NEGATIVE_NUMBER));
        let sk = PublicKey::SkEd25519 {
            key: [1; 32],
            application: "ssh:".into(),
        };
        assert_eq!(HostKey::parse(&sk.to_blob()).err(), Some(UNKNOWN_TYPE));
        let mut trailing = ed25519_key(1).blob;
        trailing.push(0);
        assert!(HostKey::parse(&trailing).is_err());
    }

    fn certificate(algorithm: &str, host: &[u8], authority: &TestKey) -> Vec<u8> {
        certificate_with(algorithm, host, authority, HOST_CERTIFICATE_TYPE, &[])
    }

    fn certificate_with(
        algorithm: &str,
        host: &[u8],
        authority: &TestKey,
        certificate_type: u32,
        principals: &[u8],
    ) -> Vec<u8> {
        let mut reader = Reader::new(host);
        reader.str().unwrap();
        let mut certificate = Vec::new();
        certificate.put_str(algorithm);
        certificate.put_string(&[9; 32]);
        certificate.put_bytes(reader.remaining());
        certificate.put_bytes(&7_u64.to_be_bytes());
        certificate.put_u32(certificate_type);
        certificate.put_str("host");
        certificate.put_string(principals);
        certificate.put_bytes(&0_u64.to_be_bytes());
        certificate.put_bytes(&u64::MAX.to_be_bytes());
        certificate.put_string(&[]);
        certificate.put_string(&[]);
        certificate.put_string(&[]);
        certificate.put_string(&authority.blob);
        let signature = (authority.sign)(&certificate);
        certificate.put_string(&signature);
        certificate
    }

    #[test]
    fn host_certificates_are_verified_with_their_authority() {
        let host = ed25519_key(1);
        let authority = p256_key();
        let blob = certificate("ssh-ed25519-cert-v01@openssh.com", &host.blob, &authority);
        let host_key = HostKey::parse(&blob).unwrap();
        assert_eq!(host_key.certificate_authority(), Some(&authority.blob[..]));
        let signature = (host.sign)(SESSION_ID);
        assert_eq!(host_key.verify(SESSION_ID, &signature), Ok(()));

        let composite = composite_key();
        let composite_blob = certificate(
            COMPOSITE_CERTIFICATE_ALGORITHM,
            &composite.blob,
            &ed25519_key(2),
        );
        let composite_host = HostKey::parse(&composite_blob).unwrap();
        let signature = (composite.sign)(SESSION_ID);
        assert_eq!(composite_host.verify(SESSION_ID, &signature), Ok(()));

        let mut forged = blob.clone();
        let nonce_byte = forged.len() / 3;
        forged[nonce_byte] ^= 1;
        assert!(HostKey::parse(&forged).is_err());

        let nested_authority = TestKey {
            blob: blob.clone(),
            sign: Box::new(move |data| (ed25519_key(1).sign)(data)),
        };
        let nested = certificate(
            "ssh-ed25519-cert-v01@openssh.com",
            &ed25519_key(3).blob,
            &nested_authority,
        );
        assert_eq!(HostKey::parse(&nested).err(), Some(NESTED_CERTIFICATE));
    }

    #[test]
    fn certificates_are_fingerprinted_by_their_plain_key() {
        let authority = ed25519_key(2);
        let hosts = [
            ed25519_key(1),
            composite_key(),
            p256_key(),
            p384_key(),
            p521_key(),
            rsa_key(RSA_SHA256_ALGORITHM),
        ];
        for host in &hosts {
            let base = Reader::new(&host.blob).str().unwrap().to_owned();
            let algorithm = certificate_base_name(&base);
            let blob = certificate(&algorithm, &host.blob, &authority);
            let expected = Fingerprint(Sha256::digest(&host.blob).into());
            assert_eq!(
                HostKey::parse(&blob).unwrap().fingerprint(),
                expected,
                "{base}"
            );
            assert_eq!(plain_fingerprint(&blob), expected, "{base}");
            assert_eq!(plain_fingerprint(&host.blob), expected, "{base}");
            assert_eq!(HostKey::parse(&host.blob).unwrap().fingerprint(), expected);
        }
        assert_eq!(
            plain_fingerprint(b"not a key"),
            Fingerprint(Sha256::digest(b"not a key").into())
        );
    }

    fn certificate_base_name(base: &str) -> String {
        if base == composite::ALGORITHM {
            COMPOSITE_CERTIFICATE_ALGORITHM.to_owned()
        } else {
            format!("{base}{CERTIFICATE_SUFFIX}")
        }
    }

    const SK_APPLICATION: &str = "ssh:";
    const SK_FLAGS: u8 = 1;
    const SK_COUNTER: u32 = 7;

    fn sk_signed_data(data: &[u8]) -> Vec<u8> {
        let mut signed = Vec::new();
        signed.extend_from_slice(&Sha256::digest(SK_APPLICATION.as_bytes()));
        signed.push(SK_FLAGS);
        signed.extend_from_slice(&SK_COUNTER.to_be_bytes());
        signed.extend_from_slice(&Sha256::digest(data));
        signed
    }

    fn sk_signature(algorithm: &str, signature: &[u8]) -> Vec<u8> {
        let mut blob = Vec::new();
        blob.put_str(algorithm);
        blob.put_string(signature);
        blob.put_u8(SK_FLAGS);
        blob.put_u32(SK_COUNTER);
        blob
    }

    fn sk_ed25519_authority() -> TestKey {
        let key = ed25519_dalek::SigningKey::from_bytes(&[8; 32]);
        TestKey {
            blob: PublicKey::SkEd25519 {
                key: key.verifying_key().to_bytes(),
                application: SK_APPLICATION.into(),
            }
            .to_blob(),
            sign: Box::new(move |data| {
                let signature = key.sign(&sk_signed_data(data)).to_bytes();
                sk_signature(SK_ED25519_ALGORITHM, &signature)
            }),
        }
    }

    fn sk_p256_authority() -> TestKey {
        let key = p256::ecdsa::SigningKey::from_slice(&[4; 32]).unwrap();
        let mut blob = curve_blob(
            SK_ECDSA_P256_ALGORITHM,
            "nistp256",
            &key.verifying_key().to_sec1_bytes(),
        );
        blob.put_str(SK_APPLICATION);
        TestKey {
            blob,
            sign: Box::new(move |data| {
                let signature: p256::ecdsa::Signature = key.sign(&sk_signed_data(data));
                let (r, s) = signature.split_bytes();
                let mut inner = Vec::new();
                inner.put_string(&mpint(&r));
                inner.put_string(&mpint(&s));
                sk_signature(SK_ECDSA_P256_ALGORITHM, &inner)
            }),
        }
    }

    #[test]
    fn security_key_authorities_sign_host_certificates() {
        let host = ed25519_key(1);
        for authority in [sk_ed25519_authority(), sk_p256_authority()] {
            let blob = certificate("ssh-ed25519-cert-v01@openssh.com", &host.blob, &authority);
            let host_key = HostKey::parse(&blob).unwrap();
            assert_eq!(host_key.certificate_authority(), Some(&authority.blob[..]));
            let mut forged = blob.clone();
            let serial_byte = 4 + 32 + 4 + 32 + 4 + 32 + 1;
            forged[serial_byte] ^= 1;
            assert_eq!(
                HostKey::parse(&forged).err(),
                Some(BAD_CERTIFICATE_SIGNATURE)
            );
            assert_eq!(HostKey::parse(&authority.blob).err(), Some(UNKNOWN_TYPE));
        }
    }

    #[test]
    fn only_uncompressed_points_are_accepted() {
        let key = p256_key();
        let mut reader = Reader::new(&key.blob);
        reader.str().unwrap();
        reader.str().unwrap();
        let point = reader.string().unwrap();
        let mut compressed = vec![0x02 | (point[point.len() - 1] & 1)];
        compressed.extend_from_slice(&point[1..=P256_FIELD_LENGTH]);
        let blob = curve_blob(ECDSA_P256_ALGORITHM, "nistp256", &compressed);
        assert_eq!(HostKey::parse(&blob).err(), Some(BAD_POINT));
    }

    #[test]
    fn certificate_fields_are_checked_like_openssh() {
        let host = ed25519_key(1);
        let authority = ed25519_key(2);
        let algorithm = "ssh-ed25519-cert-v01@openssh.com";
        let unknown_type = certificate_with(algorithm, &host.blob, &authority, 99, &[]);
        assert_eq!(
            HostKey::parse(&unknown_type).err(),
            Some(UNKNOWN_CERTIFICATE_TYPE)
        );
        let user = certificate_with(algorithm, &host.blob, &authority, USER_CERTIFICATE, &[]);
        assert!(HostKey::parse(&user).is_ok());
        let mut principals = Vec::new();
        principals.put_str("host.example");
        principals.put_str("other.example");
        let named = certificate_with(
            algorithm,
            &host.blob,
            &authority,
            HOST_CERTIFICATE,
            &principals,
        );
        assert!(HostKey::parse(&named).is_ok());
        let broken = certificate_with(
            algorithm,
            &host.blob,
            &authority,
            HOST_CERTIFICATE,
            &[0, 0, 0, 9, 1],
        );
        assert!(HostKey::parse(&broken).is_err());
        let mut final_nul = Vec::new();
        final_nul.put_string(b"host\0");
        let with_final_nul = certificate_with(
            algorithm,
            &host.blob,
            &authority,
            HOST_CERTIFICATE,
            &final_nul,
        );
        assert!(HostKey::parse(&with_final_nul).is_ok());
        let mut nul = Vec::new();
        nul.put_string(b"host\0name");
        let with_nul = certificate_with(algorithm, &host.blob, &authority, HOST_CERTIFICATE, &nul);
        assert_eq!(HostKey::parse(&with_nul).err(), Some(BAD_PRINCIPAL));
        let mut many = Vec::new();
        for _ in 0..=MAXIMUM_PRINCIPALS {
            many.put_str("h");
        }
        let too_many = certificate_with(algorithm, &host.blob, &authority, HOST_CERTIFICATE, &many);
        assert_eq!(HostKey::parse(&too_many).err(), Some(TOO_MANY_PRINCIPALS));
    }
}
