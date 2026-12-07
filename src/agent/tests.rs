use std::io;

use super::identities::{Identities, IdentityError};
use super::message::{
    FAILURE_REPLY, IDENTITIES_ANSWER, LOCK, MAXIMUM_MESSAGE_LENGTH, REQUEST_IDENTITIES, Request,
    SIGN_REQUEST, SIGN_RESPONSE, SUCCESS_REPLY, read_message, sign_response,
};
use super::purpose::{
    CONNECTION_SERVICE, HOSTBOUND_METHOD, PUBLICKEY_METHOD, SignPurpose, USERAUTH_REQUEST,
    UserAuthentication, requires_websafe_check,
};
use crate::composite::mldsa44_ed25519::Mldsa44Ed25519Seed;
use crate::key::{ED25519_PUBLIC_KEY_LENGTH, PublicKey};
use crate::prompt::Purpose;
use crate::sshsig::{self, HashAlgorithm};
use crate::wire::{Reader, Writer as _};

const SESSION_ID: &[u8] = &[7; 32];
const USER: &str = "alice";
const UNKNOWN_REQUEST: u8 = 30;

fn sk_key(application: &str) -> PublicKey {
    PublicKey::SkEd25519 {
        key: [9; ED25519_PUBLIC_KEY_LENGTH],
        application: application.into(),
    }
}

fn composite_key() -> PublicKey {
    PublicKey::MlDsa44Ed25519(Mldsa44Ed25519Seed::from_bytes(&[3; 64]).public_key())
}

fn host_key_blob() -> Vec<u8> {
    PublicKey::Ed25519([5; ED25519_PUBLIC_KEY_LENGTH]).to_blob()
}

struct UserAuthRequest<'a> {
    session_id: &'a [u8],
    message_type: u8,
    service: &'a [u8],
    method: &'a [u8],
    signature_follows: u8,
    algorithm: &'a str,
    key_blob: &'a [u8],
    host_key: Option<&'a [u8]>,
}

impl<'a> UserAuthRequest<'a> {
    fn new(key: &'a PublicKey, key_blob: &'a [u8]) -> Self {
        Self {
            session_id: SESSION_ID,
            message_type: USERAUTH_REQUEST,
            service: CONNECTION_SERVICE,
            method: PUBLICKEY_METHOD,
            signature_follows: 1,
            algorithm: key.algorithm(),
            key_blob,
            host_key: None,
        }
    }

    fn encode(&self) -> Vec<u8> {
        let mut data = Vec::new();
        data.put_string(self.session_id);
        data.put_u8(self.message_type);
        data.put_str(USER);
        data.put_string(self.service);
        data.put_string(self.method);
        data.put_u8(self.signature_follows);
        data.put_str(self.algorithm);
        data.put_string(self.key_blob);
        if let Some(host_key) = self.host_key {
            data.put_string(host_key);
        }
        data
    }
}

fn frame(message: &[u8]) -> Vec<u8> {
    let mut framed = Vec::new();
    framed.put_string(message);
    framed
}

#[test]
fn messages_are_read_from_frames() {
    let mut stream = frame(&[REQUEST_IDENTITIES]);
    stream.extend(frame(&[UNKNOWN_REQUEST, 1, 2]));
    let mut reader = stream.as_slice();
    assert_eq!(
        &read_message(&mut reader).unwrap().unwrap()[..],
        &[REQUEST_IDENTITIES]
    );
    assert_eq!(
        &read_message(&mut reader).unwrap().unwrap()[..],
        &[UNKNOWN_REQUEST, 1, 2]
    );
    assert!(read_message(&mut reader).unwrap().is_none());
}

#[test]
fn bad_frames_are_errors() {
    let kind = |bytes: &[u8]| read_message(&mut &bytes[..]).unwrap_err().kind();
    assert_eq!(kind(&[0, 0]), io::ErrorKind::UnexpectedEof);
    assert_eq!(kind(&[0, 0, 0, 0]), io::ErrorKind::InvalidData);
    assert_eq!(kind(&[0, 0, 0, 2, 11]), io::ErrorKind::UnexpectedEof);
    let too_long = u32::try_from(MAXIMUM_MESSAGE_LENGTH + 1)
        .unwrap()
        .to_be_bytes();
    assert_eq!(kind(&too_long), io::ErrorKind::InvalidData);
    let longest = frame(&vec![0; MAXIMUM_MESSAGE_LENGTH]);
    assert_eq!(
        read_message(&mut longest.as_slice())
            .unwrap()
            .unwrap()
            .len(),
        MAXIMUM_MESSAGE_LENGTH
    );
}

#[test]
fn requests_are_parsed() {
    assert_eq!(
        Request::parse(&[REQUEST_IDENTITIES]),
        Ok(Request::RequestIdentities)
    );
    assert!(Request::parse(&[REQUEST_IDENTITIES, 0]).is_err());
    let mut sign = vec![SIGN_REQUEST];
    sign.put_string(b"key");
    sign.put_string(b"data");
    sign.put_u32(4);
    assert_eq!(
        Request::parse(&sign),
        Ok(Request::Sign {
            key_blob: b"key",
            data: b"data",
            flags: 4,
        })
    );
    assert!(Request::parse(&sign[..sign.len() - 1]).is_err());
    sign.push(0);
    assert!(Request::parse(&sign).is_err());
    assert_eq!(
        Request::parse(&[UNKNOWN_REQUEST, 1]),
        Ok(Request::Other {
            message_type: UNKNOWN_REQUEST,
            contents: &[1],
        })
    );
    let mut lock = vec![LOCK];
    lock.put_str("secret");
    assert_eq!(
        Request::parse(&lock),
        Ok(Request::Lock {
            passphrase: b"secret"
        })
    );
    assert!(Request::parse(&[LOCK, 1]).is_err());
    assert!(Request::parse(&[]).is_err());
}

#[test]
fn replies_have_the_agent_format() {
    assert_eq!(FAILURE_REPLY, [0, 0, 0, 1, 5]);
    assert_eq!(SUCCESS_REPLY, [0, 0, 0, 1, 6]);
    let response = sign_response(b"signature");
    let message = read_message(&mut response.as_slice()).unwrap().unwrap();
    let mut reader = Reader::new(&message);
    assert_eq!(reader.u8(), Ok(SIGN_RESPONSE));
    assert_eq!(reader.string(), Ok(&b"signature"[..]));
    assert!(reader.finish().is_ok());
}

fn parse_answer(answer: &[u8]) -> Vec<(Vec<u8>, String)> {
    let message = read_message(&mut &answer[..]).unwrap().unwrap();
    let mut reader = Reader::new(&message);
    assert_eq!(reader.u8(), Ok(IDENTITIES_ANSWER));
    let count = reader.u32().unwrap();
    let entries = (0..count)
        .map(|_| {
            (
                reader.string().unwrap().to_vec(),
                reader.str().unwrap().to_owned(),
            )
        })
        .collect();
    assert!(reader.finish().is_ok());
    entries
}

#[test]
fn the_identities_answer_lists_every_key() {
    let mut identities = Identities::new();
    assert!(identities.is_empty());
    assert_eq!(
        identities.answer(),
        &[0, 0, 0, 5, IDENTITIES_ANSWER, 0, 0, 0, 0]
    );
    identities.push(composite_key(), "first").unwrap();
    identities.push(sk_key("ssh:"), "second").unwrap();
    assert_eq!(
        identities.push(composite_key(), "again"),
        Err(IdentityError::Duplicate)
    );
    assert_eq!(identities.len(), 2);
    assert_eq!(
        parse_answer(identities.answer()),
        vec![
            (composite_key().to_blob(), "first".to_owned()),
            (sk_key("ssh:").to_blob(), "second".to_owned()),
        ]
    );
    let found = identities.find(&sk_key("ssh:").to_blob()).unwrap();
    assert_eq!(&*found.comment, "second");
    assert!(identities.find(&sk_key("web").to_blob()).is_none());
}

#[test]
fn the_identities_answer_stays_inside_the_message_limit() {
    let mut identities = Identities::new();
    let comment = "c".repeat(1024);
    let mut index = 0_u32;
    let error = loop {
        let mut key = [0; ED25519_PUBLIC_KEY_LENGTH];
        key[..4].copy_from_slice(&index.to_be_bytes());
        if let Err(error) = identities.push(PublicKey::Ed25519(key), &comment) {
            break error;
        }
        index += 1;
    };
    assert_eq!(error, IdentityError::AnswerTooLong);
    let answer = identities.answer();
    assert!(answer.len() - 4 <= MAXIMUM_MESSAGE_LENGTH);
    assert_eq!(parse_answer(answer).len(), identities.len());
}

#[test]
fn user_authentication_requests_are_recognised() {
    let key = composite_key();
    let blob = key.to_blob();
    let data = UserAuthRequest::new(&key, &blob).encode();
    let purpose = SignPurpose::parse(&data, &blob);
    assert_eq!(
        purpose,
        SignPurpose::UserAuthentication(UserAuthentication {
            session_id: SESSION_ID,
            user: USER.as_bytes(),
            host_key: None,
        })
    );
    assert!(purpose.is_websafe());
    assert_eq!(
        purpose.describe(),
        Purpose::UserAuthentication {
            user: USER.into(),
            host_key: None,
        }
    );

    let host_key = host_key_blob();
    let bound = UserAuthRequest {
        method: HOSTBOUND_METHOD,
        host_key: Some(&host_key),
        ..UserAuthRequest::new(&key, &blob)
    }
    .encode();
    let purpose = SignPurpose::parse(&bound, &blob);
    let Purpose::UserAuthentication {
        host_key: Some(fingerprint),
        ..
    } = purpose.describe()
    else {
        panic!("the host key is missing");
    };
    assert_eq!(
        fingerprint,
        PublicKey::Ed25519([5; ED25519_PUBLIC_KEY_LENGTH])
            .fingerprint()
            .to_string()
    );
}

#[test]
fn changed_user_authentication_requests_are_not_recognised() {
    let key = composite_key();
    let blob = key.to_blob();
    let other_blob = sk_key("ssh:").to_blob();
    let host_key = host_key_blob();
    let base = || UserAuthRequest::new(&key, &blob);
    let changed = [
        UserAuthRequest {
            session_id: b"",
            ..base()
        },
        UserAuthRequest {
            message_type: USERAUTH_REQUEST + 1,
            ..base()
        },
        UserAuthRequest {
            service: b"ssh-userauth",
            ..base()
        },
        UserAuthRequest {
            method: b"password",
            ..base()
        },
        UserAuthRequest {
            signature_follows: 0,
            ..base()
        },
        UserAuthRequest {
            algorithm: "ssh-ed25519",
            ..base()
        },
        UserAuthRequest {
            key_blob: &other_blob,
            ..base()
        },
        UserAuthRequest {
            host_key: Some(&host_key),
            ..base()
        },
        UserAuthRequest {
            method: HOSTBOUND_METHOD,
            ..base()
        },
        UserAuthRequest {
            method: HOSTBOUND_METHOD,
            host_key: Some(b"\0\0\0\x05ab"),
            ..base()
        },
    ];
    for request in changed {
        let data = request.encode();
        assert!(UserAuthentication::parse(&data, &blob).is_err());
        assert_eq!(SignPurpose::parse(&data, &blob), SignPurpose::Unknown);
    }
    let mut trailing = base().encode();
    trailing.push(0);
    assert!(UserAuthentication::parse(&trailing, &blob).is_err());
    let mut nul_user = base().encode();
    let user_offset = 4 + SESSION_ID.len() + 1 + 4;
    nul_user[user_offset] = 0;
    assert!(UserAuthentication::parse(&nul_user, &blob).is_err());
}

#[test]
fn signature_requests_are_recognised() {
    let key = sk_key("ssh:");
    let blob = key.to_blob();
    let data = sshsig::signed_data_for_message("git", HashAlgorithm::Sha512, b"commit");
    let purpose = SignPurpose::parse(&data, &blob);
    assert!(matches!(&purpose, SignPurpose::Signature(signed) if signed.namespace == "git"));
    assert!(purpose.is_websafe());
    assert_eq!(
        purpose.describe(),
        Purpose::Signature {
            namespace: "git".into(),
        }
    );
    let unknown = SignPurpose::parse(b"\0\0\0\x01x", &blob);
    assert_eq!(unknown, SignPurpose::Unknown);
    assert!(!unknown.is_websafe());
    assert_eq!(unknown.describe(), Purpose::Unknown);
}

#[test]
fn only_web_applications_need_the_websafe_check() {
    assert!(!requires_websafe_check("ssh:"));
    assert!(!requires_websafe_check("ssh:work"));
    assert!(requires_websafe_check("https://example.org"));
    assert!(requires_websafe_check("example.org"));
    assert!(requires_websafe_check(""));
}

#[test]
fn random_messages_do_not_panic() {
    let key = composite_key();
    let blob = key.to_blob();
    let valid = UserAuthRequest::new(&key, &blob).encode();
    let mut state = 0x2545_f491_4f6c_dd1d_u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for _ in 0..20_000 {
        let mut data = valid.clone();
        let changes = next() % 4 + 1;
        for _ in 0..changes {
            let index = usize::try_from(next()).unwrap() % data.len();
            data[index] = data[index].wrapping_add(u8::try_from(next() % 255 + 1).unwrap());
        }
        let cut = usize::try_from(next()).unwrap() % (data.len() + 1);
        let _ = SignPurpose::parse(&data, &blob).describe();
        let _ = SignPurpose::parse(&data[..cut], &blob);
        let _ = Request::parse(&data[..cut]);
        let _ = read_message(&mut &data[..cut]);
    }
}
