use ed25519_dalek::Signer as _;

use super::RESTRICT_DESTINATION_EXTENSION;
use crate::agent::add::CONSTRAIN_EXTENSION;
use crate::daemon::session::Session;
use crate::hostkey::{HOST_CERTIFICATE, USER_CERTIFICATE};
use crate::key::{ED25519_ALGORITHM, PublicKey, signature_blob};
use crate::wire;
use crate::wire::Writer as _;

pub(crate) const ALWAYS_VALID: (u64, u64) = (0, u64::MAX);
pub(crate) const NOW: u64 = 1_800_000_000;
pub(crate) const SESSION_A: &[u8] = &[0xa1; 32];
pub(crate) const SESSION_B: &[u8] = &[0xb2; 32];
pub(crate) const SESSION_C: &[u8] = &[0xc3; 32];
const NONCE: [u8; 32] = [9; 32];
const SERIAL: u64 = 7;

pub(crate) struct Host {
    signing: ed25519_dalek::SigningKey,
    pub blob: Vec<u8>,
}

pub fn host(seed: u8) -> Host {
    let signing = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
    let blob = PublicKey::Ed25519(signing.verifying_key().to_bytes()).to_blob();
    Host { signing, blob }
}

impl Host {
    pub fn sign(&self, data: &[u8]) -> Vec<u8> {
        signature_blob(ED25519_ALGORITHM, &self.signing.sign(data).to_bytes())
    }
}

pub(crate) struct CertificateFields<'a> {
    pub(crate) principals: &'a [&'a str],
    pub(crate) validity: (u64, u64),
    pub(crate) critical: bool,
    pub host: bool,
}

impl Default for CertificateFields<'_> {
    fn default() -> Self {
        Self {
            principals: &["*.example"],
            validity: ALWAYS_VALID,
            critical: false,
            host: true,
        }
    }
}

impl Host {
    pub(crate) fn signing_key_bytes(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    pub fn public_key(&self) -> PublicKey {
        PublicKey::Ed25519(self.signing.verifying_key().to_bytes())
    }
}

pub fn certificate(host: &Host, authority: &Host, fields: &CertificateFields<'_>) -> Vec<u8> {
    certificate_for(&host.public_key(), authority, fields)
}

pub(crate) fn certificate_for(
    key: &PublicKey,
    authority: &Host,
    fields: &CertificateFields<'_>,
) -> Vec<u8> {
    certificate_named(key.certificate_algorithm(), key, authority, fields)
}

pub(crate) fn certificate_named(
    name: &str,
    key: &PublicKey,
    authority: &Host,
    fields: &CertificateFields<'_>,
) -> Vec<u8> {
    let plain = key.to_blob();
    let mut certificate = Vec::new();
    certificate.put_str(name);
    certificate.put_string(&NONCE);
    certificate.extend_from_slice(&plain[wire::string_length(key.algorithm().len())..]);
    certificate.put_bytes(&SERIAL.to_be_bytes());
    certificate.put_u32(if fields.host {
        HOST_CERTIFICATE
    } else {
        USER_CERTIFICATE
    });
    certificate.put_str("host");
    let mut principals = Vec::new();
    for principal in fields.principals {
        principals.put_str(principal);
    }
    certificate.put_string(&principals);
    certificate.put_bytes(&fields.validity.0.to_be_bytes());
    certificate.put_bytes(&fields.validity.1.to_be_bytes());
    let mut critical = Vec::new();
    if fields.critical {
        critical.put_str("force-command");
        critical.put_string(b"");
    }
    certificate.put_string(&critical);
    certificate.put_string(&[]);
    certificate.put_string(&[]);
    certificate.put_string(&authority.blob);
    let signature = authority.sign(&certificate);
    certificate.put_string(&signature);
    certificate
}

pub fn bind_contents(host_key: &[u8], host: &Host, session_id: &[u8], forwarded: bool) -> Vec<u8> {
    let mut contents = Vec::new();
    contents.put_string(host_key);
    contents.put_string(session_id);
    contents.put_string(&host.sign(session_id));
    contents.put_u8(u8::from(forwarded));
    contents
}

pub fn session(binds: &[(&[u8], &Host, &[u8], bool)]) -> Session {
    let mut session = Session::default();
    for (host_key, host, session_id, forwarded) in binds {
        session
            .bind(&bind_contents(host_key, host, session_id, *forwarded))
            .unwrap();
    }
    session
}

pub(crate) fn hop(user: &str, hostname: &str, keys: &[(&[u8], bool)]) -> Vec<u8> {
    let mut hop = Vec::new();
    hop.put_str(user);
    hop.put_str(hostname);
    hop.put_string(&[]);
    for (blob, authority) in keys {
        hop.put_string(blob);
        hop.put_u8(u8::from(*authority));
    }
    hop
}

pub(crate) fn origin() -> Vec<u8> {
    hop("", "", &[])
}

pub fn destination(from: &[u8], to: &[u8]) -> Vec<u8> {
    let mut inner = Vec::new();
    inner.put_string(from);
    inner.put_string(to);
    inner.put_string(&[]);
    let mut destination = Vec::new();
    destination.put_string(&inner);
    destination
}

pub(crate) fn constraint(destinations: &[Vec<u8>]) -> Vec<u8> {
    let mut constraint = vec![CONSTRAIN_EXTENSION];
    constraint.put_str(RESTRICT_DESTINATION_EXTENSION);
    constraint.put_string(&destinations.concat());
    constraint
}

const USERAUTH_REQUEST: u8 = 50;

pub(crate) fn userauth(
    key: &PublicKey,
    session_id: &[u8],
    user: &str,
    host_key: Option<&[u8]>,
) -> Vec<u8> {
    let mut data = Vec::new();
    data.put_string(session_id);
    data.put_u8(USERAUTH_REQUEST);
    data.put_str(user);
    data.put_str("ssh-connection");
    data.put_str(if host_key.is_some() {
        "publickey-hostbound-v00@openssh.com"
    } else {
        "publickey"
    });
    data.put_u8(1);
    data.put_str(key.algorithm());
    data.put_string(&key.to_blob());
    if let Some(host_key) = host_key {
        data.put_string(host_key);
    }
    data
}
