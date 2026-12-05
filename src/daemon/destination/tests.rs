use super::*;
use crate::agent::destination::parse;
use crate::agent::destination::testing::{
    self, CertificateFields, Host, NOW, SESSION_A, SESSION_B, SESSION_C, bind_contents,
    certificate, destination, hop, host, origin, session,
};
use crate::key::PublicKey;

fn destinations(list: &[Vec<u8>]) -> Box<[Destination]> {
    parse(&list.concat()).unwrap()
}

fn to(host: &Host, hostname: &str, user: &str) -> Vec<u8> {
    destination(&origin(), &hop(user, hostname, &[(&host.blob, false)]))
}

fn between(from: &Host, from_name: &str, to: &Host, to_name: &str) -> Vec<u8> {
    destination(
        &hop("", from_name, &[(&from.blob, false)]),
        &hop("", to_name, &[(&to.blob, false)]),
    )
}

fn user_key() -> PublicKey {
    PublicKey::SkEd25519 {
        key: [5; 32],
        application: "ssh:".into(),
    }
}

fn userauth(session_id: &[u8], user: &str, host_key: Option<&[u8]>) -> Vec<u8> {
    testing::userauth(&user_key(), session_id, user, host_key)
}

fn sign_check(list: &[Destination], session: &Session, data: &[u8]) -> Result<(), Refusal> {
    let blob = user_key().to_blob();
    check_sign(list, session, &SignPurpose::parse(data, &blob), NOW)
}

#[test]
fn local_use_needs_no_bind_but_a_failed_bind_hides_the_key() {
    let a = host(1);
    let list = destinations(&[to(&a, "a.example", "")]);
    let local = Session::default();
    assert!(identity_permitted(&list, &local, None, NOW));
    assert!(identity_permitted(&list, &local, Some("alice"), NOW));
    let mut failed = Session::default();
    let mut bad = bind_contents(&a.blob, &a, SESSION_A, false);
    let signature_end = bad.len() - 2;
    bad[signature_end] ^= 1;
    assert!(failed.bind(&bad).is_err());
    assert!(!identity_permitted(&list, &failed, None, NOW));
}

#[test]
fn a_direct_connection_needs_a_matching_host_and_user() {
    let a = host(1);
    let b = host(2);
    let list = destinations(&[to(&a, "a.example", "alice*")]);
    let at_a = session(&[(&a.blob, &a, SESSION_A, false)]);
    assert!(identity_permitted(&list, &at_a, None, NOW));
    assert!(identity_permitted(&list, &at_a, Some("alice2"), NOW));
    assert!(!identity_permitted(&list, &at_a, Some("bob"), NOW));
    let at_b = session(&[(&b.blob, &b, SESSION_B, false)]);
    assert!(!identity_permitted(&list, &at_b, None, NOW));
}

#[test]
fn a_forwarded_connection_needs_a_constraint_for_each_hop() {
    let a = host(1);
    let b = host(2);
    let c = host(3);
    let first_hop = destinations(&[to(&a, "a.example", "")]);
    let both_hops = destinations(&[
        to(&a, "a.example", ""),
        between(&a, "a.example", &b, "b.example"),
    ]);
    let through_a = session(&[
        (&a.blob, &a, SESSION_A, true),
        (&b.blob, &b, SESSION_B, false),
    ]);
    assert!(!identity_permitted(
        &first_hop,
        &through_a,
        Some("alice"),
        NOW
    ));
    assert!(identity_permitted(
        &both_hops,
        &through_a,
        Some("alice"),
        NOW
    ));
    let through_c = session(&[
        (&c.blob, &c, SESSION_C, true),
        (&b.blob, &b, SESSION_B, false),
    ]);
    assert!(!identity_permitted(
        &both_hops,
        &through_c,
        Some("alice"),
        NOW
    ));
    let forwarded_to_a = session(&[(&a.blob, &a, SESSION_A, true)]);
    assert!(!identity_permitted(&first_hop, &forwarded_to_a, None, NOW));
    assert!(identity_permitted(&both_hops, &forwarded_to_a, None, NOW));
    assert!(!identity_permitted(
        &both_hops,
        &forwarded_to_a,
        Some("alice"),
        NOW
    ));
}

#[test]
fn a_host_certificate_matches_a_certificate_authority() {
    let a = host(1);
    let authority = host(9);
    let other_authority = host(8);
    let by_authority = |hostname: &str| {
        destinations(&[destination(
            &origin(),
            &hop("", hostname, &[(&authority.blob, true)]),
        )])
    };
    let cases = [
        (CertificateFields::default(), &authority, "a.example", true),
        (CertificateFields::default(), &authority, "a.other", false),
        (
            CertificateFields::default(),
            &other_authority,
            "a.example",
            false,
        ),
        (
            CertificateFields {
                validity: (NOW + 1, u64::MAX),
                ..CertificateFields::default()
            },
            &authority,
            "a.example",
            false,
        ),
        (
            CertificateFields {
                validity: (0, NOW),
                ..CertificateFields::default()
            },
            &authority,
            "a.example",
            false,
        ),
        (
            CertificateFields {
                validity: (NOW, NOW + 1),
                ..CertificateFields::default()
            },
            &authority,
            "a.example",
            true,
        ),
        (
            CertificateFields {
                principals: &[],
                ..CertificateFields::default()
            },
            &authority,
            "a.example",
            false,
        ),
        (
            CertificateFields {
                critical: true,
                ..CertificateFields::default()
            },
            &authority,
            "a.example",
            false,
        ),
        (
            CertificateFields {
                host: false,
                ..CertificateFields::default()
            },
            &authority,
            "a.example",
            false,
        ),
    ];
    for (index, (fields, signer, hostname, expected)) in cases.into_iter().enumerate() {
        let host_certificate = certificate(&a, signer, &fields);
        let bound = session(&[(&host_certificate, &a, SESSION_A, false)]);
        assert_eq!(
            identity_permitted(&by_authority(hostname), &bound, None, NOW),
            expected,
            "case {index}"
        );
    }
    let host_certificate = certificate(&a, &authority, &CertificateFields::default());
    let bound = session(&[(&host_certificate, &a, SESSION_A, false)]);
    let as_plain_key = destinations(&[destination(
        &origin(),
        &hop("", "a.example", &[(&authority.blob, false)]),
    )]);
    assert!(!identity_permitted(&as_plain_key, &bound, None, NOW));
    let plain = session(&[(&a.blob, &a, SESSION_A, false)]);
    assert!(!identity_permitted(
        &by_authority("a.example"),
        &plain,
        None,
        NOW
    ));
}

#[test]
fn constrained_keys_sign_only_user_authentication_of_the_last_session() {
    let a = host(1);
    let b = host(2);
    let list = destinations(&[
        to(&a, "a.example", "alice"),
        between(&a, "a.example", &b, "b.example"),
    ]);
    assert_eq!(
        sign_check(
            &list,
            &Session::default(),
            &userauth(SESSION_A, "alice", None)
        ),
        Err(Refusal::Unbound)
    );
    let at_a = session(&[(&a.blob, &a, SESSION_A, false)]);
    assert_eq!(
        sign_check(&list, &at_a, &userauth(SESSION_A, "alice", None)),
        Ok(())
    );
    assert_eq!(
        sign_check(&list, &at_a, &userauth(SESSION_A, "alice", Some(&a.blob))),
        Ok(())
    );
    assert_eq!(
        sign_check(&list, &at_a, b"SSHSIG data"),
        Err(Refusal::NotUserAuthentication)
    );
    assert_eq!(
        sign_check(&list, &at_a, &userauth(SESSION_A, "bob", None)),
        Err(Refusal::NotPermitted)
    );
    assert_eq!(
        sign_check(&list, &at_a, &userauth(SESSION_B, "alice", None)),
        Err(Refusal::OtherSession)
    );
    assert_eq!(
        sign_check(&list, &at_a, &userauth(SESSION_A, "alice", Some(&b.blob))),
        Err(Refusal::OtherHostKey)
    );
    let through_a = session(&[
        (&a.blob, &a, SESSION_A, true),
        (&b.blob, &b, SESSION_B, false),
    ]);
    assert_eq!(
        sign_check(&list, &through_a, &userauth(SESSION_B, "alice", None)),
        Err(Refusal::NoHostKey)
    );
    assert_eq!(
        sign_check(
            &list,
            &through_a,
            &userauth(SESSION_B, "alice", Some(&b.blob))
        ),
        Ok(())
    );
}

#[test]
fn a_constraint_for_a_later_hop_does_not_permit_a_direct_connection() {
    let a = host(1);
    let b = host(2);
    let list = destinations(&[between(&a, "a.example", &b, "b.example")]);
    let at_b = session(&[(&b.blob, &b, SESSION_B, false)]);
    assert!(!identity_permitted(&list, &at_b, None, NOW));
    assert!(!identity_permitted(&list, &at_b, Some("alice"), NOW));
}

#[test]
fn the_plain_key_of_a_certificate_authority_is_not_a_host_key() {
    let authority = host(9);
    let list = destinations(&[destination(
        &origin(),
        &hop("", "a.example", &[(&authority.blob, true)]),
    )]);
    let at_authority = session(&[(&authority.blob, &authority, SESSION_A, false)]);
    assert!(!identity_permitted(&list, &at_authority, None, NOW));
}

#[test]
fn each_hop_of_a_long_chain_needs_its_own_constraint() {
    let a = host(1);
    let b = host(2);
    let c = host(3);
    let chain = session(&[
        (&a.blob, &a, SESSION_A, true),
        (&b.blob, &b, SESSION_B, true),
        (&c.blob, &c, SESSION_C, false),
    ]);
    let without_b_to_c = destinations(&[
        to(&a, "a.example", ""),
        between(&a, "a.example", &b, "b.example"),
        between(&a, "a.example", &c, "c.example"),
    ]);
    assert!(!identity_permitted(
        &without_b_to_c,
        &chain,
        Some("alice"),
        NOW
    ));
    let with_b_to_c = destinations(&[
        to(&a, "a.example", ""),
        between(&a, "a.example", &b, "b.example"),
        between(&b, "b.example", &c, "c.example"),
    ]);
    assert!(identity_permitted(&with_b_to_c, &chain, Some("alice"), NOW));
}

#[test]
fn a_too_long_user_name_is_refused_before_matching() {
    let a = host(1);
    let list = destinations(&[to(&a, "a.example", "*")]);
    let at_a = session(&[(&a.blob, &a, SESSION_A, false)]);
    let longest = "u".repeat(MAXIMUM_USER_PATTERN_LENGTH);
    assert_eq!(
        sign_check(&list, &at_a, &userauth(SESSION_A, &longest, None)),
        Ok(())
    );
    let too_long = "u".repeat(MAXIMUM_USER_PATTERN_LENGTH + 1);
    assert_eq!(
        sign_check(&list, &at_a, &userauth(SESSION_A, &too_long, None)),
        Err(Refusal::UserTooLong)
    );
}
