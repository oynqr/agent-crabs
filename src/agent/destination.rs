use crate::hostkey::{self, HostKey};
use crate::key::certificate_base;
use crate::wire::{FormatError, Reader, Result};

pub(crate) const RESTRICT_DESTINATION_EXTENSION: &str = "restrict-destination-v00@openssh.com";
pub(crate) const MAXIMUM_DESTINATIONS: usize = 1024;
pub(crate) const MAXIMUM_USER_PATTERN_LENGTH: usize = 256;

const NO_DESTINATIONS: FormatError = FormatError("the destination constraint is empty");
const TOO_MANY_DESTINATIONS: FormatError =
    FormatError("the key has too many destination constraints");
const RESERVED_DATA: FormatError =
    FormatError("the destination constraint has unsupported extensions");
const USER_TOO_LONG: FormatError = FormatError("the user pattern is too long");
const INCONSISTENT_ORIGIN: FormatError =
    FormatError("the origin of the destination constraint isn't consistent");
const INCOMPLETE_DESTINATION: FormatError =
    FormatError("the destination constraint has no host name or no host key");
const CERTIFICATE_HOP_KEY: FormatError =
    FormatError("a host key of a destination constraint is a certificate");
const BAD_HOP_KEY: FormatError = FormatError("a host key of a destination constraint isn't valid");
const BAD_AUTHORITY_FLAG: FormatError = FormatError("the certificate authority flag isn't 0 or 1");

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HopKey {
    pub blob: Box<[u8]>,
    pub authority: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Hop {
    pub user: Option<Box<str>>,
    pub(crate) hostname: Option<Box<str>>,
    pub keys: Box<[HopKey]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destination {
    pub from: Hop,
    pub to: Hop,
}

fn optional(text: &str) -> Option<Box<str>> {
    (!text.is_empty()).then(|| text.into())
}

fn parse_hop(data: &[u8]) -> Result<Hop> {
    let mut reader = Reader::new(data);
    let user = reader.str()?;
    let hostname = reader.str()?;
    if !reader.string()?.is_empty() {
        return Err(RESERVED_DATA);
    }
    if user.len() > MAXIMUM_USER_PATTERN_LENGTH {
        return Err(USER_TOO_LONG);
    }
    let mut keys = Vec::new();
    while !reader.remaining().is_empty() {
        let blob = reader.string()?;
        let authority = match reader.u8()? {
            0 => false,
            1 => true,
            _ => return Err(BAD_AUTHORITY_FLAG),
        };
        if Reader::new(blob)
            .str()
            .is_ok_and(|name| certificate_base(name).is_some())
        {
            return Err(CERTIFICATE_HOP_KEY);
        }
        if authority {
            hostkey::check_authority(blob)
        } else {
            HostKey::parse(blob).map(drop)
        }
        .map_err(|_| BAD_HOP_KEY)?;
        keys.push(HopKey {
            blob: blob.into(),
            authority,
        });
    }
    Ok(Hop {
        user: optional(user),
        hostname: optional(hostname),
        keys: keys.into_boxed_slice(),
    })
}

fn parse_destination(reader: &mut Reader<'_>) -> Result<Destination> {
    let mut destination = Reader::new(reader.string()?);
    let from = parse_hop(destination.string()?)?;
    let to = parse_hop(destination.string()?)?;
    if !destination.string()?.is_empty() {
        return Err(RESERVED_DATA);
    }
    destination.finish()?;
    if from.hostname.is_none() != from.keys.is_empty() || from.user.is_some() {
        return Err(INCONSISTENT_ORIGIN);
    }
    if to.hostname.is_none() || to.keys.is_empty() {
        return Err(INCOMPLETE_DESTINATION);
    }
    Ok(Destination { from, to })
}

pub fn parse(data: &[u8]) -> Result<Box<[Destination]>> {
    let mut list = Reader::new(data);
    let mut destinations = Vec::new();
    while !list.remaining().is_empty() {
        if destinations.len() >= MAXIMUM_DESTINATIONS {
            return Err(TOO_MANY_DESTINATIONS);
        }
        destinations.push(parse_destination(&mut list)?);
    }
    if destinations.is_empty() {
        return Err(NO_DESTINATIONS);
    }
    Ok(destinations.into_boxed_slice())
}

#[cfg(test)]
pub(crate) mod testing;
#[cfg(test)]
mod tests;
