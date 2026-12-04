use p256::ecdsa::signature::Verifier as _;
use rsa::BoxedUint;
use rsa::pkcs1v15;
use rsa::traits::PublicKeyParts as _;
use sha2::{Digest as _, Sha256, Sha512};

use crate::composite::{self, CompositePublicKey};
use crate::key::{ED25519_ALGORITHM, Fingerprint, PublicKey, SignatureError};
use crate::wire::{FormatError, Reader, Result};

pub const ECDSA_P256_ALGORITHM: &str = "ecdsa-sha2-nistp256";
pub const ECDSA_P384_ALGORITHM: &str = "ecdsa-sha2-nistp384";
pub const ECDSA_P521_ALGORITHM: &str = "ecdsa-sha2-nistp521";
pub const RSA_ALGORITHM: &str = "ssh-rsa";
pub const RSA_SHA256_ALGORITHM: &str = "rsa-sha2-256";
pub const RSA_SHA512_ALGORITHM: &str = "rsa-sha2-512";
pub const CERTIFICATE_SUFFIX: &str = "-cert-v01@openssh.com";
pub const COMPOSITE_CERTIFICATE_ALGORITHM: &str = "ssh-mldsa44-ed25519-cert";
pub const MINIMUM_RSA_BITS: usize = 1024;
pub const MAXIMUM_RSA_BITS: usize = 16384;

const P256_FIELD_LENGTH: usize = 32;
const P384_FIELD_LENGTH: usize = 48;
const P521_FIELD_LENGTH: usize = 66;
const NEGATIVE_SIGN_BIT: u8 = 0x80;
const U64_LENGTH: usize = 8;

const UNKNOWN_TYPE: FormatError = FormatError("the host key type is not supported");
const WRONG_CURVE: FormatError = FormatError("the curve name does not agree with the key type");
const BAD_POINT: FormatError = FormatError("the host key is not a valid curve point");
const BAD_RSA_KEY: FormatError = FormatError("the RSA host key is not valid");
const NEGATIVE_NUMBER: FormatError = FormatError("a number is negative");
const NUMBER_TOO_LARGE: FormatError = FormatError("a number is too large");
const NESTED_CERTIFICATE: FormatError = FormatError("a certificate authority is a certificate");
const BAD_CERTIFICATE_SIGNATURE: FormatError =
    FormatError("the certificate signature is not valid");

#[derive(Debug, Clone)]
enum Plain {
    Ssh(PublicKey),
    P256(p256::ecdsa::VerifyingKey),
    P384(p384::ecdsa::VerifyingKey),
    P521(p521::ecdsa::VerifyingKey),
    Rsa(rsa::PublicKey),
}

#[derive(Debug, Clone)]
pub struct HostKey {
    blob: Box<[u8]>,
    key: Plain,
    certificate_authority: Option<Box<[u8]>>,
}

fn unsigned_number(bytes: &[u8]) -> Result<&[u8]> {
    if bytes
        .first()
        .is_some_and(|first| first & NEGATIVE_SIGN_BIT != 0)
    {
        return Err(NEGATIVE_NUMBER);
    }
    let start = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(bytes.len());
    Ok(&bytes[start..])
}

fn read_u64(reader: &mut Reader<'_>) -> Result<u64> {
    Ok(u64::from_be_bytes(*reader.array::<U64_LENGTH>()?))
}

fn read_curve<K>(
    reader: &mut Reader<'_>,
    curve: &str,
    parse: impl FnOnce(&[u8]) -> Option<K>,
) -> Result<K> {
    if reader.str()? != curve {
        return Err(WRONG_CURVE);
    }
    parse(reader.string()?).ok_or(BAD_POINT)
}

fn read_plain(algorithm: &str, reader: &mut Reader<'_>) -> Result<Plain> {
    match algorithm {
        ED25519_ALGORITHM => Ok(Plain::Ssh(PublicKey::Ed25519(*reader.fixed_string()?))),
        composite::ALGORITHM => Ok(Plain::Ssh(PublicKey::MlDsa44Ed25519(
            CompositePublicKey::from_bytes(reader.fixed_string()?),
        ))),
        ECDSA_P256_ALGORITHM => read_curve(reader, "nistp256", |point| {
            p256::ecdsa::VerifyingKey::from_sec1_bytes(point).ok()
        })
        .map(Plain::P256),
        ECDSA_P384_ALGORITHM => read_curve(reader, "nistp384", |point| {
            p384::ecdsa::VerifyingKey::from_sec1_bytes(point).ok()
        })
        .map(Plain::P384),
        ECDSA_P521_ALGORITHM => read_curve(reader, "nistp521", |point| {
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

fn certificate_base(algorithm: &str) -> Option<&str> {
    if algorithm == COMPOSITE_CERTIFICATE_ALGORITHM {
        return Some(composite::ALGORITHM);
    }
    algorithm.strip_suffix(CERTIFICATE_SUFFIX)
}

fn fixed_number<const N: usize>(bytes: &[u8]) -> Result<[u8; N]> {
    let digits = unsigned_number(bytes)?;
    if digits.len() > N {
        return Err(NUMBER_TOO_LARGE);
    }
    let mut fixed = [0; N];
    fixed[N - digits.len()..].copy_from_slice(digits);
    Ok(fixed)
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
        pkcs1v15::Signature::try_from(&padded[..]).map_err(|_| SignatureError::Invalid)?;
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

impl Plain {
    fn verify(
        &self,
        data: &[u8],
        signature_blob: &[u8],
    ) -> std::result::Result<(), SignatureError> {
        if let Self::Ssh(key) = self {
            return key.verify(data, signature_blob);
        }
        let mut reader = Reader::new(signature_blob);
        let algorithm = reader.str()?;
        let signature = reader.string()?;
        reader.finish()?;
        let invalid = |_| SignatureError::Invalid;
        match self {
            Self::Ssh(_) => Err(SignatureError::Invalid),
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
            Self::P256(_) | Self::P384(_) | Self::P521(_) => Err(SignatureError::WrongAlgorithm),
        }
    }
}

impl HostKey {
    pub fn parse(blob: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(blob);
        let algorithm = reader.str()?;
        let Some(base) = certificate_base(algorithm) else {
            let key = read_plain(algorithm, &mut reader)?;
            reader.finish()?;
            return Ok(Self {
                blob: blob.into(),
                key,
                certificate_authority: None,
            });
        };
        reader.string()?;
        let key = read_plain(base, &mut reader)?;
        read_u64(&mut reader)?;
        reader.u32()?;
        reader.string()?;
        reader.string()?;
        read_u64(&mut reader)?;
        read_u64(&mut reader)?;
        reader.string()?;
        reader.string()?;
        reader.string()?;
        let authority_blob = reader.string()?;
        let signed_length = blob.len() - reader.remaining().len();
        let signature = reader.string()?;
        reader.finish()?;
        let authority = Self::parse(authority_blob)?;
        if authority.certificate_authority.is_some() {
            return Err(NESTED_CERTIFICATE);
        }
        authority
            .verify(&blob[..signed_length], signature)
            .map_err(|_| BAD_CERTIFICATE_SIGNATURE)?;
        Ok(Self {
            blob: blob.into(),
            key,
            certificate_authority: Some(authority_blob.into()),
        })
    }

    pub fn blob(&self) -> &[u8] {
        &self.blob
    }

    pub fn certificate_authority(&self) -> Option<&[u8]> {
        self.certificate_authority.as_deref()
    }

    pub fn fingerprint(&self) -> Fingerprint {
        Fingerprint(Sha256::digest(&self.blob).into())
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
    use crate::key::signature_blob;
    use crate::wire::Writer as _;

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
        let mut reader = Reader::new(host);
        reader.str().unwrap();
        let mut certificate = Vec::new();
        certificate.put_str(algorithm);
        certificate.put_string(&[9; 32]);
        certificate.put_bytes(reader.remaining());
        certificate.put_bytes(&7_u64.to_be_bytes());
        certificate.put_u32(HOST_CERTIFICATE_TYPE);
        certificate.put_str("host");
        certificate.put_string(&[]);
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
}
