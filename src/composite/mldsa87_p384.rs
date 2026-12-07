use std::fmt;
use std::sync::Arc;

use ml_dsa::{EncodedVerifyingKey, MlDsa87, SigningKey, VerifyingKey};
use p384::ecdsa::signature::{Signer as _, Verifier as _};
use zeroize::Zeroize;

use super::{CompositeError, PREFIX, SHA512_LENGTH, representative};
use crate::wire::{self, FormatError, Reader, Writer as _};

pub const ALGORITHM: &str = "ssh-mldsa87-p384";
pub(crate) const LABEL: &[u8] = b"COMPSIG-MLDSA87-ECDSA-P384-SHA512";

pub(crate) const MLDSA87_SEED_LENGTH: usize = 32;
pub(crate) const P384_SCALAR_LENGTH: usize = 48;
pub const SECRET_LENGTH: usize = MLDSA87_SEED_LENGTH + P384_SCALAR_LENGTH;

pub const MLDSA87_PUBLIC_KEY_LENGTH: usize = 2592;
const POINT_TAG_LENGTH: usize = 1;
pub(crate) const P384_POINT_LENGTH: usize = POINT_TAG_LENGTH + 2 * P384_SCALAR_LENGTH;
pub(crate) const PUBLIC_KEY_LENGTH: usize =
    MLDSA87_PUBLIC_KEY_LENGTH + wire::string_length(P384_POINT_LENGTH);

pub const MLDSA87_SIGNATURE_LENGTH: usize = 4627;
const SIGN_BYTE_LENGTH: usize = 1;
pub(crate) const MAXIMUM_SIGNATURE_LENGTH: usize =
    MLDSA87_SIGNATURE_LENGTH + 2 * wire::string_length(SIGN_BYTE_LENGTH + P384_SCALAR_LENGTH);

const UNCOMPRESSED_POINT: u8 = 4;
const INVALID_PUBLIC_KEY: FormatError =
    FormatError("the ML-DSA-87 and P-384 public key isn't valid");
const HALF_ORDER_LENGTH: usize = P384_SCALAR_LENGTH / 2;
const P384_ORDER_MINUS_ONE: [u8; P384_SCALAR_LENGTH] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf,
    0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x72,
];
const SCALAR_ATTEMPTS: usize = 64;
const REPRESENTATIVE_LENGTH: usize = PREFIX.len() + LABEL.len() + 1 + SHA512_LENGTH;

fn all_zero(bytes: &[u8]) -> bool {
    bytes.iter().fold(0, |collected, byte| collected | byte) == 0
}

fn same_bytes(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .fold(0, |collected, (one, other)| collected | (one ^ other))
            == 0
}

fn invalid_signature<E>(_: E) -> CompositeError {
    CompositeError::InvalidSignature
}

fn invalid_private_key<E>(_: E) -> CompositeError {
    CompositeError::InvalidPrivateKey
}

fn message_representative(message: &[u8]) -> [u8; REPRESENTATIVE_LENGTH] {
    representative(LABEL, message)
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Mldsa87P384PublicKey(Arc<[u8; PUBLIC_KEY_LENGTH]>);

impl AsRef<[u8]> for Mldsa87P384PublicKey {
    fn as_ref(&self) -> &[u8] {
        &self.0[..]
    }
}

impl Mldsa87P384PublicKey {
    pub fn from_bytes(bytes: &[u8; PUBLIC_KEY_LENGTH]) -> Result<Self, CompositeError> {
        let key = Self(Arc::new(*bytes));
        key.p384()?;
        Ok(key)
    }

    pub fn read(reader: &mut Reader<'_>) -> wire::Result<Self> {
        Self::from_bytes(reader.fixed_string()?).map_err(|_| INVALID_PUBLIC_KEY)
    }

    pub fn as_bytes(&self) -> &[u8; PUBLIC_KEY_LENGTH] {
        &self.0
    }

    fn mldsa87(&self) -> &[u8; MLDSA87_PUBLIC_KEY_LENGTH] {
        self.0
            .first_chunk()
            .expect("the composite public key has an ML-DSA-87 part")
    }

    fn p384(&self) -> Result<p384::ecdsa::VerifyingKey, CompositeError> {
        let mut reader = Reader::new(&self.0[MLDSA87_PUBLIC_KEY_LENGTH..]);
        let point = reader
            .fixed_string::<P384_POINT_LENGTH>()
            .map_err(|_| CompositeError::InvalidPublicKey)?;
        if point[0] != UNCOMPRESSED_POINT {
            return Err(CompositeError::InvalidPublicKey);
        }
        p384::ecdsa::VerifyingKey::from_sec1_bytes(point)
            .map_err(|_| CompositeError::InvalidPublicKey)
    }

    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), CompositeError> {
        let mut reader = Reader::new(signature);
        let mldsa87_signature = reader
            .array::<MLDSA87_SIGNATURE_LENGTH>()
            .map_err(invalid_signature)?;
        let r =
            wire::fixed_number::<P384_SCALAR_LENGTH>(reader.string().map_err(invalid_signature)?)
                .map_err(invalid_signature)?;
        let s =
            wire::fixed_number::<P384_SCALAR_LENGTH>(reader.string().map_err(invalid_signature)?)
                .map_err(invalid_signature)?;
        reader.finish().map_err(invalid_signature)?;

        let representative = message_representative(message);
        let encoded = EncodedVerifyingKey::<MlDsa87>::try_from(&self.mldsa87()[..])
            .map_err(|_| CompositeError::InvalidPublicKey)?;
        let mldsa87_key = VerifyingKey::<MlDsa87>::decode(&encoded);
        let mldsa87_signature = ml_dsa::Signature::<MlDsa87>::try_from(&mldsa87_signature[..])
            .map_err(invalid_signature)?;
        if !mldsa87_key.verify_with_context(&representative, LABEL, &mldsa87_signature) {
            return Err(CompositeError::InvalidSignature);
        }

        let mut scalars = [0; 2 * P384_SCALAR_LENGTH];
        scalars[..P384_SCALAR_LENGTH].copy_from_slice(&r);
        scalars[P384_SCALAR_LENGTH..].copy_from_slice(&s);
        let p384_signature =
            p384::ecdsa::Signature::from_slice(&scalars).map_err(invalid_signature)?;
        self.p384()?
            .verify(&representative, &p384_signature)
            .map_err(invalid_signature)
    }
}

impl fmt::Debug for Mldsa87P384PublicKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("Mldsa87P384PublicKey")
            .field(&format_args!("{:02x?}..", &self.0[..8]))
            .finish()
    }
}

pub struct Mldsa87P384Secret(Box<[u8; SECRET_LENGTH]>);

impl Mldsa87P384Secret {
    pub fn from_bytes(bytes: &[u8; SECRET_LENGTH]) -> Result<Self, CompositeError> {
        let mut secret = Self(Box::new([0; SECRET_LENGTH]));
        secret.0.copy_from_slice(bytes);
        secret.check_scalar()?;
        Ok(secret)
    }

    pub(crate) fn from_openssh(private: &[u8]) -> Result<Self, CompositeError> {
        let mut reader = Reader::new(private);
        let seed = reader
            .array::<MLDSA87_SEED_LENGTH>()
            .map_err(invalid_private_key)?;
        let digits = reader
            .string()
            .and_then(wire::unsigned_number)
            .map_err(invalid_private_key)?;
        reader.finish().map_err(invalid_private_key)?;
        let padding = P384_SCALAR_LENGTH
            .checked_sub(digits.len())
            .ok_or(CompositeError::InvalidPrivateKey)?;
        let mut secret = Self(Box::new([0; SECRET_LENGTH]));
        secret.0[..MLDSA87_SEED_LENGTH].copy_from_slice(seed);
        secret.0[MLDSA87_SEED_LENGTH + padding..].copy_from_slice(digits);
        secret.check_scalar()?;
        Ok(secret)
    }

    pub fn generate() -> Result<Self, CompositeError> {
        let mut secret = Self(Box::new([0; SECRET_LENGTH]));
        getrandom::fill(&mut secret.0[..MLDSA87_SEED_LENGTH])
            .map_err(|_| CompositeError::Randomness)?;
        for _ in 0..SCALAR_ATTEMPTS {
            getrandom::fill(&mut secret.0[MLDSA87_SEED_LENGTH..])
                .map_err(|_| CompositeError::Randomness)?;
            if secret.check_scalar().is_ok() {
                return Ok(secret);
            }
        }
        Err(CompositeError::Randomness)
    }

    pub fn as_bytes(&self) -> &[u8; SECRET_LENGTH] {
        &self.0
    }

    fn scalar(&self) -> &[u8] {
        &self.0[MLDSA87_SEED_LENGTH..]
    }

    fn check_scalar(&self) -> Result<(), CompositeError> {
        let scalar = self.scalar();
        let too_short = all_zero(&scalar[..HALF_ORDER_LENGTH]);
        let largest = same_bytes(scalar, &P384_ORDER_MINUS_ONE);
        if too_short | largest {
            return Err(CompositeError::InvalidPrivateKey);
        }
        p384::SecretKey::from_slice(scalar)
            .map(drop)
            .map_err(|_| CompositeError::InvalidPrivateKey)
    }

    fn p384_key(&self) -> p384::ecdsa::SigningKey {
        p384::ecdsa::SigningKey::from_slice(self.scalar())
            .expect("a composite secret has a valid P-384 scalar")
    }

    fn mldsa87_key(&self) -> SigningKey<MlDsa87> {
        let mut seed = ml_dsa::Seed::try_from(&self.0[..MLDSA87_SEED_LENGTH])
            .expect("the composite secret has an ML-DSA-87 seed");
        let key = SigningKey::<MlDsa87>::from_seed(&seed);
        seed.zeroize();
        key
    }

    pub fn signing_key(&self) -> Mldsa87P384SigningKey {
        Mldsa87P384SigningKey {
            mldsa87: Box::new(self.mldsa87_key()),
            p384: self.p384_key(),
        }
    }

    pub fn public_key(&self) -> Mldsa87P384PublicKey {
        self.signing_key().public_key()
    }

    pub fn sign(&self, message: &[u8]) -> Result<Box<[u8]>, CompositeError> {
        self.signing_key().sign(message)
    }
}

impl Drop for Mldsa87P384Secret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for Mldsa87P384Secret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Mldsa87P384Secret(..)")
    }
}

pub struct Mldsa87P384SigningKey {
    mldsa87: Box<SigningKey<MlDsa87>>,
    p384: p384::ecdsa::SigningKey,
}

impl Mldsa87P384SigningKey {
    pub fn public_key(&self) -> Mldsa87P384PublicKey {
        let mut bytes = Box::new([0; PUBLIC_KEY_LENGTH]);
        let (mldsa87, rest) = bytes.split_at_mut(MLDSA87_PUBLIC_KEY_LENGTH);
        let verifying_key: &VerifyingKey<MlDsa87> = self.mldsa87.as_ref().as_ref();
        mldsa87.copy_from_slice(&verifying_key.encode());
        let point = self.p384.verifying_key().to_sec1_bytes();
        let mut encoded = Vec::with_capacity(rest.len());
        encoded.put_string(&point);
        rest.copy_from_slice(&encoded);
        Mldsa87P384PublicKey(Arc::from(bytes))
    }

    pub fn sign(&self, message: &[u8]) -> Result<Box<[u8]>, CompositeError> {
        let representative = message_representative(message);
        let mldsa87_signature = self
            .mldsa87
            .expanded_key()
            .sign_randomized(&representative, LABEL, &mut getrandom::SysRng)
            .map_err(|_| CompositeError::Signing)?;
        let p384_signature: p384::ecdsa::Signature = self.p384.sign(&representative);
        let (r, s) = p384_signature.split_bytes();
        let mut signature = Vec::with_capacity(MAXIMUM_SIGNATURE_LENGTH);
        signature.put_bytes(&mldsa87_signature.encode());
        signature.put_mpint(&r);
        signature.put_mpint(&s);
        Ok(signature.into_boxed_slice())
    }
}

impl fmt::Debug for Mldsa87P384SigningKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Mldsa87P384SigningKey(..)")
    }
}

#[cfg(test)]
mod tests {
    use base64ct::{Base64, Encoding as _};
    use sha2::{Digest as _, Sha512};

    use super::*;

    const KAT: &str = include_str!("../../tests/data/openssh/composite-mldsa87-p384.json");
    const COMPRESSED_POINT: u8 = 2;
    const SIGNATURE_ATTEMPTS: usize = 32;

    fn kat_value(name: &str) -> Vec<u8> {
        let marker = format!("\"{name}\": \"");
        let start = KAT.find(&marker).unwrap() + marker.len();
        let end = start + KAT[start..].find('"').unwrap();
        Base64::decode_vec(&KAT[start..end]).unwrap()
    }

    fn kat_secret(name: &str) -> Mldsa87P384Secret {
        Mldsa87P384Secret::from_bytes(kat_value(name).as_slice().try_into().unwrap()).unwrap()
    }

    fn kat_public(name: &str) -> Mldsa87P384PublicKey {
        Mldsa87P384PublicKey::from_bytes(kat_value(name).as_slice().try_into().unwrap()).unwrap()
    }

    fn fixed_secret() -> Mldsa87P384Secret {
        let mut bytes = [7; SECRET_LENGTH];
        bytes[MLDSA87_SEED_LENGTH] = 0;
        Mldsa87P384Secret::from_bytes(&bytes).unwrap()
    }

    #[test]
    fn openssh_keys_expand_to_their_public_keys() {
        assert_eq!(kat_secret("sk").public_key(), kat_public("pk"));
        assert_eq!(kat_secret("keySk").public_key(), kat_public("keyPk"));
    }

    #[test]
    fn an_openssh_signature_verifies() {
        kat_public("pk")
            .verify(&kat_value("m"), &kat_value("s"))
            .unwrap();
        let mut other = kat_value("m");
        other[0] ^= 1;
        assert_eq!(
            kat_public("pk").verify(&other, &kat_value("s")),
            Err(CompositeError::InvalidSignature)
        );
        assert_eq!(
            kat_public("keyPk").verify(&kat_value("m"), &kat_value("s")),
            Err(CompositeError::InvalidSignature)
        );
    }

    #[test]
    fn representative_has_the_composite_layout() {
        let representative = message_representative(b"message");
        assert_eq!(&representative[..PREFIX.len()], PREFIX);
        assert_eq!(
            &representative[PREFIX.len()..PREFIX.len() + LABEL.len()],
            LABEL
        );
        assert_eq!(representative[PREFIX.len() + LABEL.len()], 0);
        assert_eq!(
            &representative[PREFIX.len() + LABEL.len() + 1..],
            &Sha512::digest(b"message")[..]
        );
    }

    #[test]
    fn signature_verifies_with_the_public_key() {
        let secret = fixed_secret();
        let signature = secret.sign(b"message").unwrap();
        assert!(signature.len() <= MAXIMUM_SIGNATURE_LENGTH);
        secret.public_key().verify(b"message", &signature).unwrap();
        let generated = Mldsa87P384Secret::generate().unwrap();
        generated
            .public_key()
            .verify(b"message", &generated.sign(b"message").unwrap())
            .unwrap();
    }

    #[test]
    fn each_part_of_the_signature_is_checked() {
        let secret = fixed_secret();
        let public_key = secret.public_key();
        let signature = secret.sign(b"message").unwrap();
        for index in [
            0,
            MLDSA87_SIGNATURE_LENGTH - 1,
            MLDSA87_SIGNATURE_LENGTH + wire::string_length(0),
            signature.len() - 1,
        ] {
            let mut changed = signature.to_vec();
            changed[index] ^= 1;
            assert!(public_key.verify(b"message", &changed).is_err());
        }
        let mut longer = signature.to_vec();
        longer.push(0);
        assert!(public_key.verify(b"message", &longer).is_err());
        assert!(
            public_key
                .verify(b"message", &signature[..signature.len() - 1])
                .is_err()
        );
    }

    #[test]
    fn signature_with_one_part_from_another_key_fails() {
        let secret = fixed_secret();
        let other = Mldsa87P384Secret::generate().unwrap();
        let ours = secret.sign(b"message").unwrap();
        let foreign = other.sign(b"message").unwrap();
        let mut mixed = ours[..MLDSA87_SIGNATURE_LENGTH].to_vec();
        mixed.extend_from_slice(&foreign[MLDSA87_SIGNATURE_LENGTH..]);
        assert!(secret.public_key().verify(b"message", &mixed).is_err());
        let mut mixed = foreign[..MLDSA87_SIGNATURE_LENGTH].to_vec();
        mixed.extend_from_slice(&ours[MLDSA87_SIGNATURE_LENGTH..]);
        assert!(secret.public_key().verify(b"message", &mixed).is_err());
    }

    #[test]
    fn invalid_scalars_and_points_are_refused() {
        let mut zero = [1; SECRET_LENGTH];
        zero[MLDSA87_SEED_LENGTH..].fill(0);
        assert_eq!(
            Mldsa87P384Secret::from_bytes(&zero).err(),
            Some(CompositeError::InvalidPrivateKey)
        );
        let mut too_large = [1; SECRET_LENGTH];
        too_large[MLDSA87_SEED_LENGTH..].fill(0xff);
        assert_eq!(
            Mldsa87P384Secret::from_bytes(&too_large).err(),
            Some(CompositeError::InvalidPrivateKey)
        );
        let valid = kat_value("pk");
        let mut compressed: [u8; PUBLIC_KEY_LENGTH] = valid.as_slice().try_into().unwrap();
        compressed[MLDSA87_PUBLIC_KEY_LENGTH + wire::string_length(0)] = COMPRESSED_POINT;
        assert_eq!(
            Mldsa87P384PublicKey::from_bytes(&compressed).err(),
            Some(CompositeError::InvalidPublicKey)
        );
        let mut off_curve: [u8; PUBLIC_KEY_LENGTH] = valid.as_slice().try_into().unwrap();
        off_curve[PUBLIC_KEY_LENGTH - 1] ^= 1;
        assert_eq!(
            Mldsa87P384PublicKey::from_bytes(&off_curve).err(),
            Some(CompositeError::InvalidPublicKey)
        );
        let mut wrong_length: [u8; PUBLIC_KEY_LENGTH] = valid.as_slice().try_into().unwrap();
        wrong_length[MLDSA87_PUBLIC_KEY_LENGTH + wire::string_length(0) - 1] =
            u8::try_from(P384_POINT_LENGTH - 1).unwrap();
        assert_eq!(
            Mldsa87P384PublicKey::from_bytes(&wrong_length).err(),
            Some(CompositeError::InvalidPublicKey)
        );
    }

    fn secret_with_scalar(
        scalar: &[u8; P384_SCALAR_LENGTH],
    ) -> Result<Mldsa87P384Secret, CompositeError> {
        let mut bytes = [1; SECRET_LENGTH];
        bytes[MLDSA87_SEED_LENGTH..].copy_from_slice(scalar);
        Mldsa87P384Secret::from_bytes(&bytes)
    }

    #[test]
    fn scalars_have_the_range_of_openssh() {
        let mut order = P384_ORDER_MINUS_ONE;
        order[P384_SCALAR_LENGTH - 1] += 1;
        assert!(secret_with_scalar(&order).is_err());
        assert_eq!(
            secret_with_scalar(&P384_ORDER_MINUS_ONE).err(),
            Some(CompositeError::InvalidPrivateKey)
        );
        let mut below = P384_ORDER_MINUS_ONE;
        below[P384_SCALAR_LENGTH - 1] -= 1;
        assert!(secret_with_scalar(&below).is_ok());
        let mut short = [0xff; P384_SCALAR_LENGTH];
        short[..HALF_ORDER_LENGTH].fill(0);
        assert_eq!(
            secret_with_scalar(&short).err(),
            Some(CompositeError::InvalidPrivateKey)
        );
        short[HALF_ORDER_LENGTH - 1] = 1;
        assert!(secret_with_scalar(&short).is_ok());
    }

    #[test]
    fn mldsa_signatures_are_randomized() {
        let secret = fixed_secret();
        let first = secret.sign(b"message").unwrap();
        let second = secret.sign(b"message").unwrap();
        assert_ne!(
            first[..MLDSA87_SIGNATURE_LENGTH],
            second[..MLDSA87_SIGNATURE_LENGTH]
        );
    }

    #[test]
    fn scalars_with_and_without_a_sign_byte_verify() {
        let secret = fixed_secret();
        let public_key = secret.public_key();
        let short_scalar = wire::string_length(P384_SCALAR_LENGTH);
        let mut seen_short = false;
        let mut seen_sign_byte = false;
        for attempt in 0..SIGNATURE_ATTEMPTS {
            let message = attempt.to_be_bytes();
            let signature = secret.sign(&message).unwrap();
            public_key.verify(&message, &signature).unwrap();
            let scalars_length = signature.len() - MLDSA87_SIGNATURE_LENGTH;
            seen_short |= scalars_length < 2 * short_scalar;
            seen_sign_byte |= scalars_length > 2 * short_scalar;
            if seen_short && seen_sign_byte {
                return;
            }
        }
        panic!("the signatures did not have both scalar forms");
    }

    fn openssh_private_part(seed: &[u8], scalar: &[u8]) -> Vec<u8> {
        let mut private = seed.to_vec();
        private.put_mpint(scalar);
        private
    }

    #[test]
    fn openssh_private_parts_are_read() {
        let expected = kat_value("keySk");
        let (seed, scalar) = expected.split_at(MLDSA87_SEED_LENGTH);
        let secret = Mldsa87P384Secret::from_openssh(&openssh_private_part(seed, scalar)).unwrap();
        assert_eq!(&secret.as_bytes()[..], &expected[..]);

        let mut short_scalar = [0; P384_SCALAR_LENGTH];
        short_scalar[HALF_ORDER_LENGTH..].fill(0x11);
        short_scalar[HALF_ORDER_LENGTH - 1] = 1;
        let secret =
            Mldsa87P384Secret::from_openssh(&openssh_private_part(seed, &short_scalar)).unwrap();
        assert_eq!(&secret.as_bytes()[MLDSA87_SEED_LENGTH..], &short_scalar[..]);
    }

    #[test]
    fn invalid_openssh_private_parts_are_refused() {
        let expected = kat_value("keySk");
        let (seed, scalar) = expected.split_at(MLDSA87_SEED_LENGTH);
        let valid = openssh_private_part(seed, scalar);
        let mut trailing = valid.clone();
        trailing.push(0);
        let mut negative = seed.to_vec();
        negative.put_string(&[wire::NEGATIVE_SIGN_BIT]);
        let mut too_long = seed.to_vec();
        too_long.put_string(&[1; P384_SCALAR_LENGTH + 1]);
        let mut zero = seed.to_vec();
        zero.put_mpint(&[]);
        let mut largest = seed.to_vec();
        largest.put_mpint(&P384_ORDER_MINUS_ONE);
        let cases = [
            &valid[..MLDSA87_SEED_LENGTH - 1],
            &valid[..valid.len() - 1],
            &trailing,
            &negative,
            &too_long,
            &zero,
            &largest,
        ];
        for case in cases {
            assert_eq!(
                Mldsa87P384Secret::from_openssh(case).err(),
                Some(CompositeError::InvalidPrivateKey)
            );
        }
    }

    #[test]
    fn public_keys_are_read_from_ssh_strings() {
        let public = kat_value("keyPk");
        let mut data = Vec::new();
        data.put_string(&public);
        let mut reader = Reader::new(&data);
        let key = Mldsa87P384PublicKey::read(&mut reader).unwrap();
        assert_eq!(&key.as_bytes()[..], &public[..]);
        reader.finish().unwrap();

        let mut changed = public.clone();
        changed[MLDSA87_PUBLIC_KEY_LENGTH + wire::string_length(0)] = COMPRESSED_POINT;
        let mut data = Vec::new();
        data.put_string(&changed);
        assert_eq!(
            Mldsa87P384PublicKey::read(&mut Reader::new(&data)).err(),
            Some(INVALID_PUBLIC_KEY)
        );
        assert!(Mldsa87P384PublicKey::read(&mut Reader::new(&data[..data.len() - 1])).is_err());
    }

    #[test]
    fn debug_output_hides_the_secret() {
        assert_eq!(format!("{:?}", fixed_secret()), "Mldsa87P384Secret(..)");
        assert_eq!(
            format!("{:?}", fixed_secret().signing_key()),
            "Mldsa87P384SigningKey(..)"
        );
    }
}
