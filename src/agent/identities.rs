use std::fmt;

use crate::agent::message::{
    IDENTITIES_ANSWER, LENGTH_PREFIX_LENGTH, MAXIMUM_MESSAGE_LENGTH, empty_frame, patch_length,
};
use crate::key::PublicKey;
use crate::wire::{self, Writer};

const COUNT_OFFSET: usize = LENGTH_PREFIX_LENGTH + 1;
const COUNT_LENGTH: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityError {
    Duplicate,
    AnswerTooLong,
}

impl fmt::Display for IdentityError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Duplicate => "the agent already has this key",
            Self::AnswerTooLong => "the agent has too many keys to list them",
        })
    }
}

impl std::error::Error for IdentityError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub key: PublicKey,
    pub blob: Box<[u8]>,
    pub comment: Box<str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identities {
    entries: Vec<Identity>,
    answer: Vec<u8>,
}

impl Default for Identities {
    fn default() -> Self {
        Self::new()
    }
}

impl Identities {
    pub fn new() -> Self {
        let mut answer = empty_frame(IDENTITIES_ANSWER, COUNT_LENGTH);
        answer.put_u32(0);
        Self {
            entries: Vec::new(),
            answer,
        }
    }

    pub fn push(&mut self, key: PublicKey, comment: &str) -> Result<(), IdentityError> {
        let blob = key.to_blob().into_boxed_slice();
        if self.find(&blob).is_some() {
            return Err(IdentityError::Duplicate);
        }
        let entry_length = wire::string_length(blob.len()) + wire::string_length(comment.len());
        if self.answer.len() - LENGTH_PREFIX_LENGTH + entry_length > MAXIMUM_MESSAGE_LENGTH {
            return Err(IdentityError::AnswerTooLong);
        }
        self.answer.reserve_exact(entry_length);
        self.answer.put_string(&blob);
        self.answer.put_str(comment);
        self.entries.push(Identity {
            key,
            blob,
            comment: comment.into(),
        });
        let count = u32::try_from(self.entries.len()).expect("the key count fits the answer");
        self.answer[COUNT_OFFSET..COUNT_OFFSET + COUNT_LENGTH]
            .copy_from_slice(&count.to_be_bytes());
        patch_length(&mut self.answer);
        Ok(())
    }

    pub fn answer(&self) -> &[u8] {
        &self.answer
    }

    pub fn find(&self, blob: &[u8]) -> Option<&Identity> {
        self.position(blob).map(|index| &self.entries[index])
    }

    pub fn position(&self, blob: &[u8]) -> Option<usize> {
        self.entries.iter().position(|entry| *entry.blob == *blob)
    }

    pub fn iter(&self) -> impl Iterator<Item = &Identity> {
        self.entries.iter()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}
