use std::collections::{HashMap, HashSet};
use std::io;
use std::path::Path;
use std::sync::Arc;

use base64ct::{Base64, Encoding as _};

use super::keys::{self, KeyConstraints};
use crate::agent::destination::{self, Destination};
use crate::agent::identities::IdentityError;
use crate::hostkey::{self, HostKey, RSA_ALGORITHM, RSA_SHA256_ALGORITHM, RSA_SHA512_ALGORITHM};
use crate::key::Fingerprint;
use crate::pattern;
use crate::wire::{Reader, Writer as _};

pub const CONSTRAINTS_NAME: &str = "constraints";
pub const KNOWN_HOSTS_PREFIX: &str = "known-hosts";
pub const MAXIMUM_KNOWN_HOSTS_LENGTH: u64 = 4 * 1024 * 1024;
const AUTHORITY_MARKER: &str = "@cert-authority";
const REVOKED_MARKER: &str = "@revoked";
const MARKER_START: char = '@';
const HASHED_START: char = '|';
const COMMENT_START: char = '#';
const FIELD_SEPARATORS: [char; 2] = [' ', '\t'];
const FINGERPRINT_PREFIX: &str = "SHA256:";
const FINGERPRINT_TEXT_LENGTH: usize = 43;
const CONFIRM_RULE: &str = "confirm";
const DESTINATION_RULE: &str = "destination";
const HOP_SEPARATOR: char = '>';
const USER_SEPARATOR: char = '@';
const ADDRESS_START: char = '[';
const ADDRESS_END: char = ']';

#[derive(Debug, Clone, PartialEq, Eq)]
struct KnownHost {
    patterns: Box<str>,
    blob: Box<[u8]>,
    authority: bool,
}

fn known_host(line: &str) -> Option<Result<KnownHost, &'static str>> {
    let line = line.trim_start_matches(FIELD_SEPARATORS);
    if line.is_empty() || line.starts_with(COMMENT_START) {
        return None;
    }
    let mut fields = line
        .split(FIELD_SEPARATORS)
        .filter(|field| !field.is_empty());
    let mut hosts = fields.next()?;
    let authority = match hosts {
        AUTHORITY_MARKER => {
            hosts = fields.next().unwrap_or_default();
            true
        }
        REVOKED_MARKER => return None,
        _ => false,
    };
    if hosts.starts_with(MARKER_START) {
        return Some(Err("the marker is not known"));
    }
    if hosts.starts_with(HASHED_START) {
        return None;
    }
    let (Some(algorithm), Some(encoded)) = (fields.next(), fields.next()) else {
        return Some(Err("the line has no key"));
    };
    let Ok(blob) = Base64::decode_vec(encoded) else {
        return Some(Err("the key is not valid Base64"));
    };
    let algorithm = match algorithm {
        RSA_SHA256_ALGORITHM | RSA_SHA512_ALGORITHM => RSA_ALGORITHM,
        other => other,
    };
    if Reader::new(&blob).str() != Ok(algorithm) {
        return Some(Err("the key type does not agree with the key data"));
    }
    if hostkey::certificate_base(algorithm).is_some() {
        return Some(Err("the key is a certificate"));
    }
    let valid = if authority {
        hostkey::check_authority(&blob).is_ok()
    } else {
        HostKey::parse(&blob).is_ok()
    };
    if !valid {
        return Some(Err("the key is not valid"));
    }
    Some(Ok(KnownHost {
        patterns: hosts.into(),
        blob: blob.into_boxed_slice(),
        authority,
    }))
}

fn known_hosts(credentials: &Path, problems: &mut Vec<String>) -> Vec<KnownHost> {
    let mut found = Vec::new();
    let Ok(entries) = keys::sorted_entries(credentials) else {
        return found;
    };
    for (name, path) in entries {
        if !name.starts_with(KNOWN_HOSTS_PREFIX) {
            continue;
        }
        let text = match keys::read_bounded_to(&path, MAXIMUM_KNOWN_HOSTS_LENGTH) {
            Ok(text) => text,
            Err(error) => {
                problems.push(format!("ignored {}: {error}", path.display()));
                continue;
            }
        };
        for (index, line) in text.lines().enumerate() {
            match known_host(line) {
                None => {}
                Some(Ok(host)) => found.push(host),
                Some(Err(reason)) => problems.push(format!(
                    "ignored line {} of {}: {reason}",
                    index + 1,
                    path.display()
                )),
            }
        }
    }
    found
}

fn encode_hop(user: &str, hostname: &str, keys: &[&KnownHost]) -> Vec<u8> {
    let mut hop = Vec::new();
    hop.put_str(user);
    hop.put_str(hostname);
    hop.put_string(&[]);
    for key in keys {
        hop.put_string(&key.blob);
        hop.put_u8(u8::from(key.authority));
    }
    hop
}

fn hop(text: &str, hosts: &[KnownHost], first: bool) -> Result<Vec<u8>, String> {
    let (user, host) = text.rsplit_once(USER_SEPARATOR).unwrap_or(("", text));
    let host = host
        .strip_prefix(ADDRESS_START)
        .and_then(|host| host.strip_suffix(ADDRESS_END))
        .unwrap_or(host);
    if host.is_empty() {
        return Err(format!("the destination {text} has no host"));
    }
    if first && text.contains(USER_SEPARATOR) {
        return Err(format!(
            "the first host {text} of a destination cannot have a user"
        ));
    }
    let lowercase = host.to_ascii_lowercase();
    let keys: Vec<&KnownHost> = hosts
        .iter()
        .filter(|known| pattern::host_list_matches(&lowercase, &known.patterns))
        .collect();
    if keys.is_empty() {
        return Err(format!("the known hosts files have no key for {host}"));
    }
    Ok(encode_hop(user, host, &keys))
}

fn encode_destination(text: &str, hosts: &[KnownHost]) -> Result<Vec<u8>, String> {
    let (from, to) = match text.split_once(HOP_SEPARATOR) {
        Some((from, to)) => (hop(from, hosts, true)?, hop(to, hosts, false)?),
        None => (encode_hop("", "", &[]), hop(text, hosts, false)?),
    };
    let mut inner = Vec::new();
    inner.put_string(&from);
    inner.put_string(&to);
    inner.put_string(&[]);
    let mut destination = Vec::new();
    destination.put_string(&inner);
    Ok(destination)
}

fn is_fingerprint(text: &str) -> bool {
    text.strip_prefix(FINGERPRINT_PREFIX)
        .is_some_and(|encoded| {
            encoded.len() == FINGERPRINT_TEXT_LENGTH
                && encoded
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'+' || byte == b'/')
        })
}

#[derive(Debug, Default)]
pub struct Configured {
    constraints: HashMap<Box<str>, KeyConstraints>,
    broken: HashSet<Box<str>>,
    all_broken: bool,
}

impl Configured {
    pub fn load(credentials: Option<&Path>, problems: &mut Vec<String>) -> Self {
        let mut configured = Self::default();
        let Some(credentials) = credentials else {
            return configured;
        };
        let path = credentials.join(CONSTRAINTS_NAME);
        let text = match keys::read_bounded(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return configured,
            Err(error) => {
                problems.push(format!(
                    "the constraints in {} are not readable, so the agent uses no configured key: {error}",
                    path.display()
                ));
                configured.all_broken = true;
                return configured;
            }
        };
        let hosts = known_hosts(credentials, problems);
        let mut destinations: HashMap<Box<str>, Vec<u8>> = HashMap::new();
        for (index, line) in text.lines().enumerate() {
            if line.trim_start().starts_with(COMMENT_START) {
                continue;
            }
            let fields: Vec<&str> = line.split_whitespace().collect();
            let Some((&fingerprint, rule)) = fields.split_first() else {
                continue;
            };
            let problem =
                |reason: &str| format!("line {} of {}: {reason}", index + 1, path.display());
            if !is_fingerprint(fingerprint) {
                problems.push(problem(
                    "the line does not begin with a key fingerprint, so the agent uses no configured key",
                ));
                configured.all_broken = true;
                continue;
            }
            let result = match rule {
                [CONFIRM_RULE] => {
                    configured
                        .constraints
                        .entry(fingerprint.into())
                        .or_default()
                        .confirm = true;
                    Ok(())
                }
                [DESTINATION_RULE, text] => encode_destination(text, &hosts).map(|encoded| {
                    destinations
                        .entry(fingerprint.into())
                        .or_default()
                        .extend(encoded);
                }),
                _ => Err("the rule is not known".to_owned()),
            };
            if let Err(reason) = result {
                problems.push(problem(&format!(
                    "{reason}, so the agent does not use the key {fingerprint}"
                )));
                configured.broken.insert(fingerprint.into());
            }
        }
        for (fingerprint, encoded) in destinations {
            match destination::parse(&encoded) {
                Ok(parsed) => {
                    configured
                        .constraints
                        .entry(fingerprint)
                        .or_default()
                        .destinations = Some(Arc::<[Destination]>::from(parsed));
                }
                Err(error) => {
                    problems.push(format!(
                        "the destinations of {fingerprint} in {} are not valid, so the agent does not use the key: {error}",
                        path.display()
                    ));
                    configured.broken.insert(fingerprint);
                }
            }
        }
        configured
    }

    pub fn constraints_for(&self, fingerprint: &Fingerprint) -> Result<KeyConstraints, String> {
        let text = fingerprint.to_string();
        if self.all_broken || self.broken.contains(text.as_str()) {
            return Err("the configured constraints of the key are not valid".into());
        }
        Ok(self
            .constraints
            .get(text.as_str())
            .cloned()
            .unwrap_or_default())
    }

    pub fn for_added(
        &self,
        fingerprint: &Fingerprint,
        added: KeyConstraints,
    ) -> Result<KeyConstraints, IdentityError> {
        let configured = self
            .constraints_for(fingerprint)
            .map_err(|_| IdentityError::ConfiguredConstraintsInvalid)?;
        if configured.destinations.is_some() && added.destinations.is_some() {
            return Err(IdentityError::ConfiguredDestinations);
        }
        Ok(self.merged(fingerprint, added))
    }

    pub fn merged(&self, fingerprint: &Fingerprint, added: KeyConstraints) -> KeyConstraints {
        let Some(configured) = self.constraints.get(fingerprint.to_string().as_str()) else {
            return added;
        };
        KeyConstraints {
            confirm: configured.confirm || added.confirm,
            expires: added.expires,
            destinations: configured.destinations.clone().or(added.destinations),
        }
    }

    pub fn unused<'a>(&'a self, used: &'a HashSet<String>) -> impl Iterator<Item = &'a str> {
        self.constraints
            .keys()
            .chain(self.broken.iter())
            .map(|fingerprint| &**fingerprint)
            .filter(|fingerprint| !used.contains(*fingerprint))
    }
}

#[cfg(test)]
mod tests;
