use super::destination::RESTRICT_DESTINATION_EXTENSION;
use crate::composite::{self, mldsa87_p384};
use crate::key::{COMPOSITE_CERTIFICATE_ALGORITHM, MLDSA87_P384_CERTIFICATE_ALGORITHM};
use crate::key::{
    ED25519_PUBLIC_KEY_LENGTH, SK_ED25519_ALGORITHM, SK_ED25519_CERTIFICATE_ALGORITHM,
};
use crate::wire::{FormatError, Reader, Result};

pub(crate) const CONSTRAIN_LIFETIME: u8 = 1;
pub(crate) const CONSTRAIN_CONFIRM: u8 = 2;
pub(crate) const CONSTRAIN_EXTENSION: u8 = 255;
pub(crate) const SK_PROVIDER_EXTENSION: &str = "sk-provider@openssh.com";
pub(crate) const INTERNAL_PROVIDER: &str = "internal";

pub(crate) const MAXIMUM_KEY_HANDLE_LENGTH: usize = 1024;
const KEY_HANDLE_TOO_LONG: FormatError = FormatError("the key handle is too long");
const LIFETIME_TWICE: FormatError = FormatError("the lifetime constraint is given twice");
const CONFIRM_TWICE: FormatError = FormatError("the confirm constraint is given twice");
const PROVIDER_TWICE: FormatError = FormatError("the sk-provider constraint is given twice");
const DESTINATION_TWICE: FormatError =
    FormatError("the restrict-destination constraint is given twice");
const UNKNOWN_CONSTRAINT: FormatError = FormatError("the key has a constraint that isn't known");
const UNKNOWN_EXTENSION: FormatError =
    FormatError("the key has a constraint extension that isn't supported");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddedKey<'a> {
    SkEd25519 {
        certificate: Option<&'a [u8]>,
        key: &'a [u8; ED25519_PUBLIC_KEY_LENGTH],
        application: &'a str,
        flags: u8,
        key_handle: &'a [u8],
    },
    PlaintextComposite,
    Unsupported(&'a str),
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Constraints<'a> {
    pub lifetime: Option<u32>,
    pub confirm: bool,
    pub(crate) sk_provider: Option<&'a str>,
    pub destinations: Option<&'a [u8]>,
}

impl<'a> Constraints<'a> {
    pub fn parse(reader: &mut Reader<'a>) -> Result<Self> {
        let mut constraints = Self::default();
        while !reader.remaining().is_empty() {
            match reader.u8()? {
                CONSTRAIN_LIFETIME => {
                    if constraints.lifetime.is_some() {
                        return Err(LIFETIME_TWICE);
                    }
                    constraints.lifetime = Some(reader.u32()?);
                }
                CONSTRAIN_CONFIRM => {
                    if constraints.confirm {
                        return Err(CONFIRM_TWICE);
                    }
                    constraints.confirm = true;
                }
                CONSTRAIN_EXTENSION => match reader.str()? {
                    SK_PROVIDER_EXTENSION => {
                        if constraints.sk_provider.is_some() {
                            return Err(PROVIDER_TWICE);
                        }
                        constraints.sk_provider = Some(reader.str()?);
                    }
                    RESTRICT_DESTINATION_EXTENSION => {
                        if constraints.destinations.is_some() {
                            return Err(DESTINATION_TWICE);
                        }
                        constraints.destinations = Some(reader.string()?);
                    }
                    _ => return Err(UNKNOWN_EXTENSION),
                },
                _ => return Err(UNKNOWN_CONSTRAINT),
            }
        }
        Ok(constraints)
    }

    pub(crate) fn has_internal_provider(&self) -> bool {
        self.sk_provider
            .is_none_or(|provider| provider.eq_ignore_ascii_case(INTERNAL_PROVIDER))
    }
}

fn read_sk<'a>(reader: &mut Reader<'a>, certificate: Option<&'a [u8]>) -> Result<AddedKey<'a>> {
    let key = reader.fixed_string()?;
    let application = reader.str()?;
    let flags = reader.u8()?;
    let key_handle = reader.string()?;
    if key_handle.len() > MAXIMUM_KEY_HANDLE_LENGTH {
        return Err(KEY_HANDLE_TOO_LONG);
    }
    reader.string()?;
    Ok(AddedKey::SkEd25519 {
        certificate,
        key,
        application,
        flags,
        key_handle,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddIdentity<'a> {
    pub key: AddedKey<'a>,
    pub comment: &'a [u8],
    pub constraints: Constraints<'a>,
}

impl<'a> AddIdentity<'a> {
    pub fn parse(reader: &mut Reader<'a>) -> Result<Self> {
        let algorithm = reader.str()?;
        let key = match algorithm {
            SK_ED25519_ALGORITHM => read_sk(reader, None)?,
            SK_ED25519_CERTIFICATE_ALGORITHM => {
                let certificate = reader.string()?;
                read_sk(reader, Some(certificate))?
            }
            composite::mldsa44_ed25519::ALGORITHM
            | mldsa87_p384::ALGORITHM
            | COMPOSITE_CERTIFICATE_ALGORITHM
            | MLDSA87_P384_CERTIFICATE_ALGORITHM => {
                return Ok(Self {
                    key: AddedKey::PlaintextComposite,
                    comment: &[],
                    constraints: Constraints::default(),
                });
            }
            other => {
                return Ok(Self {
                    key: AddedKey::Unsupported(other),
                    comment: &[],
                    constraints: Constraints::default(),
                });
            }
        };
        let comment = reader.text_bytes()?;
        let constraints = Constraints::parse(reader)?;
        Ok(Self {
            key,
            comment,
            constraints,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::Writer as _;

    #[test]
    fn plaintext_composite_keys_and_certificates_are_recognized() {
        for algorithm in [
            composite::mldsa44_ed25519::ALGORITHM,
            mldsa87_p384::ALGORITHM,
            COMPOSITE_CERTIFICATE_ALGORITHM,
            MLDSA87_P384_CERTIFICATE_ALGORITHM,
        ] {
            let mut body = Vec::new();
            body.put_str(algorithm);
            body.put_string(&[0; 32]);
            let added = AddIdentity::parse(&mut Reader::new(&body)).unwrap();
            assert_eq!(added.key, AddedKey::PlaintextComposite, "{algorithm}");
        }
        let mut body = Vec::new();
        body.put_str("ssh-ed25519");
        assert_eq!(
            AddIdentity::parse(&mut Reader::new(&body)).unwrap().key,
            AddedKey::Unsupported("ssh-ed25519")
        );
    }
}
