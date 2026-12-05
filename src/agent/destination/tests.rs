use super::testing::{CertificateFields, destination, hop, host, origin};
use super::*;
use crate::agent::add::Constraints;
use crate::key::PublicKey;
use crate::wire::Writer as _;

fn parsed(destinations: &[Vec<u8>]) -> Result<Box<[Destination]>> {
    parse(&destinations.concat())
}

#[test]
fn destination_constraints_are_parsed_like_openssh() {
    let a = host(1);
    let b = host(2);
    let parsed = parsed(&[
        destination(&origin(), &hop("alice*", "a.example", &[(&a.blob, false)])),
        destination(
            &hop("", "a.example", &[(&a.blob, false)]),
            &hop("", "b.example", &[(&b.blob, true)]),
        ),
    ])
    .unwrap();
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0].from, Hop::default());
    assert_eq!(parsed[0].to.user.as_deref(), Some("alice*"));
    assert_eq!(parsed[0].to.hostname.as_deref(), Some("a.example"));
    assert_eq!(*parsed[0].to.keys[0].blob, *a.blob);
    assert!(!parsed[0].to.keys[0].authority);
    assert_eq!(parsed[1].from.hostname.as_deref(), Some("a.example"));
    assert!(parsed[1].to.keys[0].authority);
}

#[test]
fn bad_destination_constraints_are_refused() {
    let a = host(1);
    let to_a = hop("", "a.example", &[(&a.blob, false)]);
    let mut reserved_hop = Vec::new();
    reserved_hop.put_str("");
    reserved_hop.put_str("a.example");
    reserved_hop.put_string(b"x");
    let mut reserved_destination = Vec::new();
    reserved_destination.put_string(&origin());
    reserved_destination.put_string(&to_a);
    reserved_destination.put_string(b"x");
    let mut wrapped_reserved = Vec::new();
    wrapped_reserved.put_string(&reserved_destination);
    let mut bad_flag = to_a.clone();
    bad_flag.truncate(bad_flag.len() - 1);
    bad_flag.push(2);
    let long_user = "u".repeat(MAXIMUM_USER_PATTERN_LENGTH + 1);
    let certificate = super::testing::certificate(&a, &host(9), &CertificateFields::default());
    let cases: Vec<(Vec<Vec<u8>>, FormatError)> = vec![
        (vec![], NO_DESTINATIONS),
        (vec![destination(&origin(), &reserved_hop)], RESERVED_DATA),
        (vec![wrapped_reserved], RESERVED_DATA),
        (
            vec![destination(
                &origin(),
                &hop(&long_user, "a.example", &[(&a.blob, false)]),
            )],
            USER_TOO_LONG,
        ),
        (
            vec![destination(&hop("", "a.example", &[]), &to_a)],
            INCONSISTENT_ORIGIN,
        ),
        (
            vec![destination(&hop("", "", &[(&a.blob, false)]), &to_a)],
            INCONSISTENT_ORIGIN,
        ),
        (
            vec![destination(
                &hop("alice", "a.example", &[(&a.blob, false)]),
                &to_a,
            )],
            INCONSISTENT_ORIGIN,
        ),
        (
            vec![destination(&origin(), &hop("", "", &[(&a.blob, false)]))],
            INCOMPLETE_DESTINATION,
        ),
        (
            vec![destination(&origin(), &hop("", "a.example", &[]))],
            INCOMPLETE_DESTINATION,
        ),
        (
            vec![destination(
                &origin(),
                &hop("", "a.example", &[(&certificate, false)]),
            )],
            CERTIFICATE_HOP_KEY,
        ),
        (
            vec![destination(
                &origin(),
                &hop("", "a.example", &[(b"\0\0\0\x03abc", false)]),
            )],
            BAD_HOP_KEY,
        ),
        (vec![destination(&origin(), &bad_flag)], BAD_AUTHORITY_FLAG),
        (
            vec![destination(&origin(), &to_a); MAXIMUM_DESTINATIONS + 1],
            TOO_MANY_DESTINATIONS,
        ),
    ];
    for (index, (destinations, error)) in cases.into_iter().enumerate() {
        assert_eq!(parsed(&destinations).err(), Some(error), "case {index}");
    }
    assert_eq!(
        parsed(&vec![destination(&origin(), &to_a); MAXIMUM_DESTINATIONS])
            .map(|destinations| destinations.len()),
        Ok(MAXIMUM_DESTINATIONS)
    );
}

#[test]
fn a_second_destination_constraint_is_refused() {
    let a = host(1);
    let constraint =
        super::testing::constraint(&[destination(&origin(), &hop("", "a", &[(&a.blob, false)]))]);
    let once = Constraints::parse(&mut Reader::new(&constraint)).unwrap();
    assert!(once.destinations.is_some());
    let twice = [constraint.clone(), constraint].concat();
    assert_eq!(
        Constraints::parse(&mut Reader::new(&twice)).err(),
        Some(FormatError(
            "the restrict-destination constraint is given twice"
        ))
    );
}

#[test]
fn a_security_key_can_be_a_certificate_authority_of_a_hop() {
    let a = host(1);
    let authority = PublicKey::SkEd25519 {
        key: a.signing_key_bytes(),
        application: "ssh:".into(),
    }
    .to_blob();
    let by_authority = destination(&origin(), &hop("", "*.example", &[(&authority, true)]));
    assert!(parsed(&[by_authority]).is_ok());
    let as_host_key = destination(&origin(), &hop("", "a.example", &[(&authority, false)]));
    assert_eq!(parsed(&[as_host_key]).err(), Some(BAD_HOP_KEY));
}

#[test]
fn the_longest_user_pattern_is_accepted_and_trailing_data_is_refused() {
    let a = host(1);
    let longest = "u".repeat(MAXIMUM_USER_PATTERN_LENGTH);
    let to_a = hop(&longest, "a.example", &[(&a.blob, false)]);
    assert!(parsed(&[destination(&origin(), &to_a)]).is_ok());
    let mut inner = Vec::new();
    inner.put_string(&origin());
    inner.put_string(&to_a);
    inner.put_string(&[]);
    inner.push(0);
    let mut trailing = Vec::new();
    trailing.put_string(&inner);
    assert!(parsed(&[trailing]).is_err());
}
