use super::*;

const SALT_ID: [u8; SALT_SECRET_ID_LENGTH] = [7; SALT_SECRET_ID_LENGTH];
const LOCKED_LENGTH: usize = 1;
const COUNTS: usize = 3;
const COUNT_LENGTH: usize = 4;

fn sample_list() -> KeyList {
    KeyList {
        keys: vec![
            KeyInfo {
                line: "ssh-mldsa44-ed25519 AAAA work".into(),
                source: Source::State,
                hidden: false,
                labels: vec!["yubikey 5".into(), "solo".into()],
            },
            KeyInfo {
                line: "sk-ssh-ed25519@openssh.com AAAA old".into(),
                source: Source::Runtime,
                hidden: true,
                labels: Vec::new(),
            },
        ],
        problems: vec!["ignored /x: broken".into()],
    }
}

fn sample_status() -> Status {
    Status {
        locked: true,
        keys: 3,
        hidden: 1,
        tickets: 2,
        salt: SaltOrigin::Stored,
        salt_id: Some(SALT_ID),
        salt_exported: true,
    }
}

#[test]
fn a_list_survives_encoding() {
    let list = sample_list();
    assert_eq!(decode_list(&encode_list(&list)).unwrap(), list);
    assert_eq!(
        decode_list(&encode_list(&KeyList::default())).unwrap(),
        KeyList::default()
    );
}

#[test]
fn a_status_survives_encoding() {
    let status = sample_status();
    assert_eq!(decode_status(&encode_status(&status)).unwrap(), status);
    let missing = Status {
        salt: SaltOrigin::Missing,
        salt_id: None,
        salt_exported: false,
        ..status
    };
    assert_eq!(decode_status(&encode_status(&missing)).unwrap(), missing);
}

#[test]
fn bad_payloads_are_rejected() {
    let mut list = encode_list(&sample_list());
    list.push(0);
    assert!(decode_list(&list).is_err());
    let mut status = encode_status(&sample_status());
    status[0] = 2;
    assert!(decode_status(&status).is_err());
    let mut status = encode_status(&sample_status());
    let origin_offset = LOCKED_LENGTH + COUNTS * COUNT_LENGTH;
    status[origin_offset] = 9;
    assert!(decode_status(&status).is_err());
    assert!(decode_list(&[0, 0, 0]).is_err());
}

#[test]
fn replies_carry_the_outcome() {
    let mut done = Vec::new();
    reply(&Outcome::Done(b"payload"), &mut done);
    assert_eq!(done[0], SUCCESS);
    assert_eq!(parse_reply(&done[1..]).unwrap(), Outcome::Done(b"payload"));
    let mut refused = Vec::new();
    reply(&Outcome::Refused("keys depend on it"), &mut refused);
    assert_eq!(
        parse_reply(&refused[1..]).unwrap(),
        Outcome::Refused("keys depend on it")
    );
    assert!(parse_reply(&[2]).is_err());
    assert!(parse_reply(&[]).is_err());
}

#[test]
fn keygen_requests_and_replies_are_decoded() {
    let request = KeygenRequest {
        comment: "user@host".into(),
        minimum_devices: 2,
        user_verification: true,
    };
    let encoded = encode_keygen(&request, KeyAlgorithm::MlDsa87P384);
    assert_eq!(
        decode_keygen(&encoded).unwrap(),
        (request, KeyAlgorithm::MlDsa87P384)
    );
    assert!(decode_keygen(&encoded[..encoded.len() - 1]).is_err());
    let mut wrong_boolean = encoded.clone();
    let last = wrong_boolean.len() - 1;
    wrong_boolean[last] = 2;
    assert!(decode_keygen(&wrong_boolean).is_err());
    let made = Made {
        line: "ssh-mldsa44-ed25519 AAAA user@host".into(),
        notes: vec!["no backup".into()],
    };
    let encoded = encode_made(&made);
    assert_eq!(decode_made(&encoded).unwrap(), made);
    assert!(decode_made(&[&encoded[..], &[0]].concat()).is_err());
}

#[test]
fn import_requests_carry_the_private_key_last() {
    let request = KeygenRequest {
        comment: String::new(),
        minimum_devices: 1,
        user_verification: false,
    };
    let encoded = encode_import(&request, "-----BEGIN KEY-----");
    let (decoded, private_key) = decode_import(&encoded).unwrap();
    assert_eq!(decoded, request);
    assert_eq!(private_key, "-----BEGIN KEY-----");
    assert!(decode_import(&encoded[..encoded.len() - 1]).is_err());
    assert!(decode_import(&encode_keygen(&request, KeyAlgorithm::MlDsa44Ed25519)).is_err());
}
