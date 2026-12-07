use std::fmt;

use sha2::{Digest, Sha512};

pub mod mldsa44_ed25519;
pub mod mldsa87_p384;

const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
const SHA512_LENGTH: usize = 64;
const EMPTY_CONTEXT_LENGTH: u8 = 0;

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
