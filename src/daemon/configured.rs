use std::collections::{HashMap, HashSet};
use std::io;
use std::path::Path;
use std::sync::Arc;

use base64ct::{Base64, Encoding as _};

use super::keys::{self, KeyConstraints};
use crate::agent::destination::{self, Destination};
use crate::agent::identities::IdentityError;
use crate::hostkey::{self, HostKey, RSA_SHA256_ALGORITHM, RSA_SHA512_ALGORITHM};
use crate::key::Fingerprint;
use crate::key::{RSA_ALGORITHM, certificate_base};
use crate::pattern;
use crate::wire::{Reader, Writer as _};

pub const CONSTRAINTS_NAME: &str = "constraints";
pub(crate) const KNOWN_HOSTS_PREFIX: &str = "known-hosts";
pub(crate) const MAXIMUM_KNOWN_HOSTS_LENGTH: u64 = 4 * 1024 * 1024;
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

struct KnownHostFields<'a> {
    patterns: &'a str,
    algorithm: &'a str,
    encoded: &'a str,
    authority: bool,
}

#[derive(Debug, Default)]
struct KnownHosts {
    names: Vec<String>,
    keys: Vec<KnownHost>,
    keys_of_names: Vec<Vec<usize>>,
}

impl KnownHosts {
    fn keys_of(&self, name: &str) -> Vec<&KnownHost> {
        let Some(index) = self.names.iter().position(|known| known == name) else {
            return Vec::new();
        };
        self.keys_of_names[index]
            .iter()
            .map(|&key| &self.keys[key])
            .collect()
    }
}

#[cfg(test)]
fn known_host(line: &str) -> Option<Result<KnownHost, &'static str>> {
    known_host_fields(line).map(|fields| fields.and_then(|fields| known_host_key(&fields)))
}

fn known_host_fields(line: &str) -> Option<Result<KnownHostFields<'_>, &'static str>> {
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
        return Some(Err("the marker isn't known"));
    }
    if hosts.starts_with(HASHED_START) {
        return None;
    }
    let (Some(algorithm), Some(encoded)) = (fields.next(), fields.next()) else {
        return Some(Err("the line has no key"));
    };
    Some(Ok(KnownHostFields {
        patterns: hosts,
        algorithm,
        encoded,
        authority,
    }))
}

fn known_host_key(fields: &KnownHostFields<'_>) -> Result<KnownHost, &'static str> {
    let KnownHostFields {
        patterns,
        algorithm,
        encoded,
        authority,
    } = *fields;
    let Ok(blob) = Base64::decode_vec(encoded) else {
        return Err("the key isn't valid Base64");
    };
    let algorithm = match algorithm {
        RSA_SHA256_ALGORITHM | RSA_SHA512_ALGORITHM => RSA_ALGORITHM,
        other => other,
    };
    if Reader::new(&blob).str() != Ok(algorithm) {
        return Err("the key type doesn't match the key data");
    }
    if certificate_base(algorithm).is_some() {
        return Err("the key is a certificate");
    }
    let valid = if authority {
        hostkey::check_authority(&blob).is_ok()
    } else {
        HostKey::parse(&blob).is_ok()
    };
    if !valid {
        return Err("the key isn't valid");
    }
    Ok(KnownHost {
        patterns: patterns.into(),
        blob: blob.into_boxed_slice(),
        authority,
    })
}

fn known_hosts(credentials: &Path, names: Vec<String>, problems: &mut Vec<String>) -> KnownHosts {
    let mut found = KnownHosts {
        keys_of_names: vec![Vec::new(); names.len()],
        names,
        keys: Vec::new(),
    };
    if found.names.is_empty() {
        return found;
    }
    let Ok(entries) = keys::sorted_entries(credentials) else {
        return found;
    };
    let mut matched = Vec::with_capacity(found.names.len());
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
            let result = known_host_fields(line).map(|fields| -> Result<(), &'static str> {
                let fields = fields?;
                matched.clear();
                matched.extend(found.names.iter().enumerate().filter_map(|(name, host)| {
                    pattern::host_list_matches(host, fields.patterns).then_some(name)
                }));
                if matched.is_empty() {
                    return Ok(());
                }
                let key = known_host_key(&fields)?;
                for &name in &matched {
                    found.keys_of_names[name].push(found.keys.len());
                }
                found.keys.push(key);
                Ok(())
            });
            if let Some(Err(reason)) = result {
                problems.push(format!(
                    "Ignored line {} of {}: {reason}.",
                    index + 1,
                    path.display()
                ));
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

fn user_and_host(text: &str) -> (&str, &str) {
    let (user, host) = text.rsplit_once(USER_SEPARATOR).unwrap_or(("", text));
    let host = host
        .strip_prefix(ADDRESS_START)
        .and_then(|host| host.strip_suffix(ADDRESS_END))
        .unwrap_or(host);
    (user, host)
}

fn hops(destination: &str) -> impl Iterator<Item = &str> {
    let (from, to) = destination
        .split_once(HOP_SEPARATOR)
        .map_or((None, destination), |(from, to)| (Some(from), to));
    from.into_iter().chain([to])
}

fn named_hosts(text: &str) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let (Some(_), Some(DESTINATION_RULE), Some(destination), None) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        for hop in hops(destination) {
            let name = user_and_host(hop).1.to_ascii_lowercase();
            if !name.is_empty() && !names.contains(&name) {
                names.push(name);
            }
        }
    }
    names
}

fn hop(text: &str, hosts: &KnownHosts, first: bool) -> Result<Vec<u8>, String> {
    let (user, host) = user_and_host(text);
    if host.is_empty() {
        return Err(format!("the destination {text} has no host"));
    }
    if first && text.contains(USER_SEPARATOR) {
        return Err(format!(
            "the first host {text} of a destination can't have a user"
        ));
    }
    let keys = hosts.keys_of(&host.to_ascii_lowercase());
    if keys.is_empty() {
        return Err(format!("the known hosts files have no host key for {host}"));
    }
    Ok(encode_hop(user, host, &keys))
}

fn encode_destination(text: &str, hosts: &KnownHosts) -> Result<Vec<u8>, String> {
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
                    "Can't read the constraints in {}, so the agent uses no configured key: {}.",
                    path.display(),
                    crate::storage::reason(&error)
                ));
                configured.all_broken = true;
                return configured;
            }
        };
        let hosts = known_hosts(credentials, named_hosts(&text), problems);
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
                |reason: &str| format!("Line {} of {}: {reason}", index + 1, path.display());
            if !is_fingerprint(fingerprint) {
                problems.push(problem(
                    "the line doesn't begin with a key fingerprint, so the agent uses no configured key.",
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
                _ => Err("the rule isn't known".to_owned()),
            };
            if let Err(reason) = result {
                problems.push(problem(&format!(
                    "{reason}, so the agent doesn't use the key {fingerprint}."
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
                        "The destinations of {fingerprint} in {} aren't valid, so the agent doesn't use the key: {error}.",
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
            return Err("The configured constraints of the key aren't valid.".into());
        }
        Ok(self
            .constraints
            .get(text.as_str())
            .cloned()
            .unwrap_or_default())
    }

    pub(crate) fn for_added(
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

    pub(crate) fn merged(
        &self,
        fingerprint: &Fingerprint,
        added: KeyConstraints,
    ) -> KeyConstraints {
        let Some(configured) = self.constraints.get(fingerprint.to_string().as_str()) else {
            return added;
        };
        KeyConstraints {
            confirm: configured.confirm || added.confirm,
            expires: added.expires,
            destinations: configured.destinations.clone().or(added.destinations),
        }
    }

    pub(crate) fn unused<'a>(&'a self, used: &'a HashSet<String>) -> impl Iterator<Item = &'a str> {
        self.constraints
            .keys()
            .chain(self.broken.iter())
            .map(|fingerprint| &**fingerprint)
            .filter(|fingerprint| !used.contains(*fingerprint))
    }
}

#[cfg(test)]
mod tests;
