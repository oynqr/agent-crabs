use std::fmt;
use std::sync::Arc;

use ed25519_dalek::Signer as _;
use ml_dsa::{EncodedVerifyingKey, MlDsa44, SigningKey, VerifyingKey};
use sha2::{Digest, Sha512};
use zeroize::Zeroize;

pub mod mldsa87_p384;

pub const ALGORITHM: &str = "ssh-mldsa44-ed25519";
pub(crate) const LABEL: &[u8] = b"COMPSIG-MLDSA44-Ed25519-SHA512";
const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";

pub(crate) const MLDSA44_SEED_LENGTH: usize = 32;
pub(crate) const ED25519_SEED_LENGTH: usize = 32;
pub const SEED_LENGTH: usize = MLDSA44_SEED_LENGTH + ED25519_SEED_LENGTH;

pub(crate) const MLDSA44_PUBLIC_KEY_LENGTH: usize = 1312;
pub const ED25519_PUBLIC_KEY_LENGTH: usize = 32;
pub(crate) const PUBLIC_KEY_LENGTH: usize = MLDSA44_PUBLIC_KEY_LENGTH + ED25519_PUBLIC_KEY_LENGTH;

pub(crate) const MLDSA44_SIGNATURE_LENGTH: usize = 2420;
pub(crate) const ED25519_SIGNATURE_LENGTH: usize = 64;
pub(crate) const SIGNATURE_LENGTH: usize = MLDSA44_SIGNATURE_LENGTH + ED25519_SIGNATURE_LENGTH;

const SHA512_LENGTH: usize = 64;
const EMPTY_CONTEXT_LENGTH: u8 = 0;
const REPRESENTATIVE_LENGTH: usize = PREFIX.len() + LABEL.len() + 1 + SHA512_LENGTH;

pub type Signature = [u8; SIGNATURE_LENGTH];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompositeError {
    Randomness,
    Signing,
    InvalidSignature,
    InvalidPublicKey,
    InvalidPrivateKey,
}

impl fmt::Display for CompositeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Randomness => "the system didn't supply random data",
            Self::Signing => "the ML-DSA signature operation failed",
            Self::InvalidSignature => "the signature isn't valid",
            Self::InvalidPublicKey => "the public key isn't valid",
            Self::InvalidPrivateKey => "the private key isn't valid",
        })
    }
}

impl std::error::Error for CompositeError {}

fn representative<const N: usize>(label: &[u8], message: &[u8]) -> [u8; N] {
    let mut representative = [0; N];
    let (prefix, rest) = representative.split_at_mut(PREFIX.len());
    prefix.copy_from_slice(PREFIX);
    let (label_part, rest) = rest.split_at_mut(label.len());
    label_part.copy_from_slice(label);
    let (context_length, hash) = rest.split_at_mut(1);
    context_length[0] = EMPTY_CONTEXT_LENGTH;
    hash.copy_from_slice(&Sha512::digest(message));
    representative
}

pub(crate) fn message_representative(message: &[u8]) -> [u8; REPRESENTATIVE_LENGTH] {
    representative(LABEL, message)
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub struct CompositePublicKey(Arc<[u8; PUBLIC_KEY_LENGTH]>);

impl AsRef<[u8]> for CompositePublicKey {
    fn as_ref(&self) -> &[u8] {
        &self.0[..]
    }
}

impl CompositePublicKey {
    pub fn from_bytes(bytes: &[u8; PUBLIC_KEY_LENGTH]) -> Self {
        Self(Arc::new(*bytes))
    }

    pub fn as_bytes(&self) -> &[u8; PUBLIC_KEY_LENGTH] {
        &self.0
    }

    fn mldsa44(&self) -> &[u8; MLDSA44_PUBLIC_KEY_LENGTH] {
        self.0
            .first_chunk()
            .expect("the composite public key has an ML-DSA-44 part")
    }

    fn ed25519(&self) -> &[u8; ED25519_PUBLIC_KEY_LENGTH] {
        self.0
            .last_chunk()
            .expect("the composite public key has an Ed25519 part")
    }

    pub fn verify(&self, message: &[u8], signature: &Signature) -> Result<(), CompositeError> {
        let representative = message_representative(message);
        let (mldsa44_signature, ed25519_signature) = signature.split_at(MLDSA44_SIGNATURE_LENGTH);

        let encoded = EncodedVerifyingKey::<MlDsa44>::try_from(&self.mldsa44()[..])
            .map_err(|_| CompositeError::InvalidPublicKey)?;
        let mldsa44_key = VerifyingKey::<MlDsa44>::decode(&encoded);
        let mldsa44_signature = ml_dsa::Signature::<MlDsa44>::try_from(mldsa44_signature)
            .map_err(|_| CompositeError::InvalidSignature)?;
        if !mldsa44_key.verify_with_context(&representative, LABEL, &mldsa44_signature) {
            return Err(CompositeError::InvalidSignature);
        }

        let ed25519_key = ed25519_dalek::VerifyingKey::from_bytes(self.ed25519())
            .map_err(|_| CompositeError::InvalidPublicKey)?;
        let ed25519_signature = ed25519_dalek::Signature::from_bytes(
            ed25519_signature
                .try_into()
                .expect("the composite signature has an Ed25519 part"),
        );
        ed25519_key
            .verify_strict(&representative, &ed25519_signature)
            .map_err(|_| CompositeError::InvalidSignature)
    }
}

impl fmt::Debug for CompositePublicKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("CompositePublicKey")
            .field(&format_args!("{:02x?}..", &self.0[..8]))
            .finish()
    }
}

pub struct CompositeSeed(Box<[u8; SEED_LENGTH]>);

impl CompositeSeed {
    pub fn from_bytes(bytes: &[u8; SEED_LENGTH]) -> Self {
        let mut seed = Self(Box::new([0; SEED_LENGTH]));
        seed.0.copy_from_slice(bytes);
        seed
    }

    pub fn generate() -> Result<Self, CompositeError> {
        let mut seed = Self(Box::new([0; SEED_LENGTH]));
        getrandom::fill(&mut seed.0[..]).map_err(|_| CompositeError::Randomness)?;
        Ok(seed)
    }

    pub fn as_bytes(&self) -> &[u8; SEED_LENGTH] {
        &self.0
    }

    fn mldsa44_seed(&self) -> ml_dsa::Seed {
        ml_dsa::Seed::try_from(&self.0[..MLDSA44_SEED_LENGTH])
            .expect("the composite seed has an ML-DSA-44 part")
    }

    fn ed25519_key(&self) -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(
            self.0
                .last_chunk()
                .expect("the composite seed has an Ed25519 part"),
        )
    }

    fn mldsa44_key(&self) -> SigningKey<MlDsa44> {
        let mut seed = self.mldsa44_seed();
        let key = SigningKey::<MlDsa44>::from_seed(&seed);
        seed.zeroize();
        key
    }

    pub fn signing_key(&self) -> CompositeSigningKey {
        CompositeSigningKey {
            mldsa44: Box::new(self.mldsa44_key()),
            ed25519: self.ed25519_key(),
        }
    }

    pub fn public_key(&self) -> CompositePublicKey {
        self.signing_key().public_key()
    }

    pub fn sign(&self, message: &[u8]) -> Result<Box<Signature>, CompositeError> {
        self.signing_key().sign(message)
    }
}

pub struct CompositeSigningKey {
    mldsa44: Box<SigningKey<MlDsa44>>,
    ed25519: ed25519_dalek::SigningKey,
}

impl CompositeSigningKey {
    pub fn public_key(&self) -> CompositePublicKey {
        let mut bytes = Box::new([0; PUBLIC_KEY_LENGTH]);
        let (mldsa44, ed25519) = bytes.split_at_mut(MLDSA44_PUBLIC_KEY_LENGTH);
        let verifying_key: &VerifyingKey<MlDsa44> = self.mldsa44.as_ref().as_ref();
        mldsa44.copy_from_slice(&verifying_key.encode());
        ed25519.copy_from_slice(self.ed25519.verifying_key().as_bytes());
        CompositePublicKey(Arc::from(bytes))
    }

    pub fn sign(&self, message: &[u8]) -> Result<Box<Signature>, CompositeError> {
        let representative = message_representative(message);
        let mut signature = Box::new([0; SIGNATURE_LENGTH]);
        let (mldsa44, ed25519) = signature.split_at_mut(MLDSA44_SIGNATURE_LENGTH);
        let mldsa44_signature = self
            .mldsa44
            .expanded_key()
            .sign_randomized(&representative, LABEL, &mut getrandom::SysRng)
            .map_err(|_| CompositeError::Signing)?;
        mldsa44.copy_from_slice(&mldsa44_signature.encode());
        ed25519.copy_from_slice(&self.ed25519.sign(&representative).to_bytes());
        Ok(signature)
    }
}

impl fmt::Debug for CompositeSigningKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CompositeSigningKey(..)")
    }
}

impl Drop for CompositeSeed {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for CompositeSeed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CompositeSeed(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixed_seed() -> CompositeSeed {
        let mut bytes = [0; SEED_LENGTH];
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = u8::try_from(index).unwrap();
        }
        CompositeSeed::from_bytes(&bytes)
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
        let seed = fixed_seed();
        let signature = seed.sign(b"message").unwrap();
        seed.public_key().verify(b"message", &signature).unwrap();
    }

    #[test]
    fn signatures_are_randomized() {
        let seed = fixed_seed();
        assert_ne!(
            seed.sign(b"message").unwrap(),
            seed.sign(b"message").unwrap()
        );
    }

    #[test]
    fn public_key_is_deterministic() {
        assert_eq!(fixed_seed().public_key(), fixed_seed().public_key());
        assert_ne!(
            fixed_seed().public_key(),
            CompositeSeed::generate().unwrap().public_key()
        );
    }

    #[test]
    fn changed_message_fails() {
        let seed = fixed_seed();
        let signature = seed.sign(b"message").unwrap();
        assert_eq!(
            seed.public_key().verify(b"other", &signature),
            Err(CompositeError::InvalidSignature)
        );
    }

    #[test]
    fn each_part_of_the_signature_is_checked() {
        let seed = fixed_seed();
        let public_key = seed.public_key();
        let signature = seed.sign(b"message").unwrap();
        for index in [
            0,
            MLDSA44_SIGNATURE_LENGTH - 1,
            MLDSA44_SIGNATURE_LENGTH,
            SIGNATURE_LENGTH - 1,
        ] {
            let mut changed = signature.clone();
            changed[index] ^= 1;
            assert!(public_key.verify(b"message", &changed).is_err());
        }
    }

    #[test]
    fn signature_with_one_part_from_another_key_fails() {
        let seed = fixed_seed();
        let other = CompositeSeed::generate().unwrap();
        let mut mixed = seed.sign(b"message").unwrap();
        let foreign = other.sign(b"message").unwrap();
        mixed[MLDSA44_SIGNATURE_LENGTH..].copy_from_slice(&foreign[MLDSA44_SIGNATURE_LENGTH..]);
        assert!(seed.public_key().verify(b"message", &mixed).is_err());
    }

    #[test]
    fn debug_output_hides_the_seed() {
        assert_eq!(format!("{:?}", fixed_seed()), "CompositeSeed(..)");
    }
}
