use std::fmt;
use std::ops::Range;
use std::sync::Arc;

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
    ConfiguredConstraintsInvalid,
    ConfiguredDestinations,
}

impl fmt::Display for IdentityError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Duplicate => "the agent already has this key",
            Self::AnswerTooLong => "the agent has too many keys to list them",
            Self::ConfiguredConstraintsInvalid => {
                "the configured constraints of the key aren't valid"
            }
            Self::ConfiguredDestinations => {
                "the configuration specifies the destinations of this key"
            }
        })
    }
}

impl std::error::Error for IdentityError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub key: PublicKey,
    pub comment: Box<str>,
    blob: Range<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identities {
    entries: Vec<Identity>,
    answer: Arc<[u8]>,
}

impl Default for Identities {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug)]
pub(crate) struct IdentitiesBuilder {
    identities: Identities,
    answer: Vec<u8>,
}

impl Default for IdentitiesBuilder {
    fn default() -> Self {
        let identities = Identities::new();
        let answer = identities.answer.to_vec();
        Self { identities, answer }
    }
}

impl IdentitiesBuilder {
    pub fn push(&mut self, key: PublicKey, comment: &str) -> Result<(), IdentityError> {
        self.identities.append(&mut self.answer, key, comment)
    }

    pub fn finish(self) -> Identities {
        Identities {
            answer: self.answer.into(),
            ..self.identities
        }
    }
}

impl Identities {
    pub fn new() -> Self {
        let mut answer = empty_frame(IDENTITIES_ANSWER, COUNT_LENGTH);
        answer.put_u32(0);
        Self {
            entries: Vec::new(),
            answer: answer.into(),
        }
    }

    pub(crate) fn from_keys<'a>(
        keys: impl IntoIterator<Item = (PublicKey, &'a str)>,
    ) -> Result<Self, IdentityError> {
        let mut builder = IdentitiesBuilder::default();
        for (key, comment) in keys {
            builder.push(key, comment)?;
        }
        Ok(builder.finish())
    }

    pub fn push(&mut self, key: PublicKey, comment: &str) -> Result<(), IdentityError> {
        let mut answer = Vec::with_capacity(
            self.answer.len()
                + wire::string_length(key.blob_length())
                + wire::string_length(comment.len()),
        );
        answer.extend_from_slice(&self.answer);
        self.append(&mut answer, key, comment)?;
        self.answer = answer.into();
        Ok(())
    }

    fn append(
        &mut self,
        answer: &mut Vec<u8>,
        key: PublicKey,
        comment: &str,
    ) -> Result<(), IdentityError> {
        let blob = key.to_blob();
        if position_in(&self.entries, answer, &blob).is_some() {
            return Err(IdentityError::Duplicate);
        }
        let entry_length = wire::string_length(blob.len()) + wire::string_length(comment.len());
        if answer.len() - LENGTH_PREFIX_LENGTH + entry_length > MAXIMUM_MESSAGE_LENGTH {
            return Err(IdentityError::AnswerTooLong);
        }
        let start = answer.len() + wire::string_length(0);
        answer.put_string(&blob);
        answer.put_str(comment);
        self.entries.push(Identity {
            key,
            comment: comment.into(),
            blob: start..start + blob.len(),
        });
        let count = u32::try_from(self.entries.len()).expect("the key count fits the answer");
        answer[COUNT_OFFSET..COUNT_OFFSET + COUNT_LENGTH].copy_from_slice(&count.to_be_bytes());
        patch_length(answer);
        Ok(())
    }

    pub(crate) fn shared_answer(&self) -> Arc<[u8]> {
        Arc::clone(&self.answer)
    }

    pub fn answer(&self) -> &[u8] {
        &self.answer
    }

    pub fn find(&self, blob: &[u8]) -> Option<&Identity> {
        self.position(blob).map(|index| &self.entries[index])
    }

    pub fn position(&self, blob: &[u8]) -> Option<usize> {
        position_in(&self.entries, &self.answer, blob)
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

fn position_in(entries: &[Identity], answer: &[u8], blob: &[u8]) -> Option<usize> {
    entries
        .iter()
        .position(|entry| answer.get(entry.blob.clone()) == Some(blob))
}
