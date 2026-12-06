use std::process::Command;
use std::thread;
use std::time::Duration;

use super::*;

const SERIAL_VARIABLE: &str = "AGENT_CRABS_KEYRING_SERIAL";
const CHILD_TEST: &str = "keyring::tests::a_child_process_cannot_read_a_ticket";
const CHILD_PASSED: &str = "test result: ok. 1 passed";
const NON_POSSESSOR_BITS: u32 = 0x00ff_ffff;
const LIFETIME: Duration = Duration::from_secs(60);
const SHORT_LIFETIME: Duration = Duration::from_secs(1);
const AFTER_EXPIRY: Duration = Duration::from_millis(3_100);

fn seed(value: u8) -> [u8; SEED_LENGTH] {
    [value; SEED_LENGTH]
}

#[test]
fn a_stored_ticket_is_read_back() {
    let store = TicketStore::open().unwrap();
    let ticket = store
        .store("agent-crabs-test-read", &seed(7), LIFETIME)
        .unwrap();
    assert_eq!(*store.read(ticket).unwrap(), seed(7));
}

#[test]
fn a_thread_started_later_reads_the_ticket() {
    let store = TicketStore::open().unwrap();
    let ticket = store
        .store("agent-crabs-test-thread", &seed(9), LIFETIME)
        .unwrap();
    let read = thread::scope(|scope| scope.spawn(|| store.read(ticket)).join().unwrap());
    assert_eq!(*read.unwrap(), seed(9));
}

#[test]
fn only_the_possessor_has_permissions() {
    let store = TicketStore::open().unwrap();
    let ticket = store
        .store("agent-crabs-test-permissions", &seed(1), LIFETIME)
        .unwrap();
    let permissions = store.permissions(ticket).unwrap().bits();
    assert_eq!(permissions, ticket_permissions().bits());
    assert_eq!(permissions & NON_POSSESSOR_BITS, 0);
}

#[test]
fn a_ticket_expires_after_its_lifetime() {
    let store = TicketStore::open().unwrap();
    let ticket = store
        .store("agent-crabs-test-expiry", &seed(2), SHORT_LIFETIME)
        .unwrap();
    assert!(store.read(ticket).is_ok());
    thread::sleep(AFTER_EXPIRY);
    assert!(store.read(ticket).is_err());
}

#[test]
fn the_kernel_keeps_a_ticket_a_little_longer_than_the_agent() {
    assert_eq!(kernel_timeout(LIFETIME).unwrap(), 62);
    assert_eq!(kernel_timeout(Duration::from_millis(1_500)).unwrap(), 4);
    assert_eq!(kernel_timeout(Duration::ZERO).unwrap(), 3);
    assert!(kernel_timeout(Duration::MAX).is_err());
}

#[test]
fn an_expired_ticket_can_be_removed() {
    let store = TicketStore::open().unwrap();
    let ticket = store
        .store("agent-crabs-test-remove-expired", &seed(4), SHORT_LIFETIME)
        .unwrap();
    thread::sleep(AFTER_EXPIRY);
    assert!(store.read(ticket).is_err());
    store.remove(ticket).unwrap();
}

#[test]
fn a_removed_ticket_cannot_be_read() {
    let store = TicketStore::open().unwrap();
    let ticket = store
        .store("agent-crabs-test-remove", &seed(3), LIFETIME)
        .unwrap();
    store.remove(ticket).unwrap();
    assert!(store.read(ticket).is_err());
}

#[test]
fn a_child_process_cannot_read_a_ticket() {
    if let Some(serial) = std::env::var_os(SERIAL_VARIABLE) {
        let serial = serial.to_str().unwrap().parse().unwrap();
        let store = TicketStore::open().unwrap();
        assert!(store.read(TicketSerial(serial)).is_err());
        return;
    }
    let store = TicketStore::open().unwrap();
    let ticket = store
        .store("agent-crabs-test-child", &seed(6), LIFETIME)
        .unwrap();
    let output = Command::new(std::env::current_exe().unwrap())
        .args([CHILD_TEST, "--exact", "--test-threads", "1"])
        .env(SERIAL_VARIABLE, ticket.0.to_string())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{stdout}");
    assert!(stdout.contains(CHILD_PASSED), "{stdout}");
    assert_eq!(*store.read(ticket).unwrap(), seed(6));
}

#[test]
fn secrets_of_other_lengths_are_kept_and_checked() {
    const LONGER_SECRET_LENGTH: usize = crate::composite::mldsa87_p384::SECRET_LENGTH;
    let store = TicketStore::open().unwrap();
    let secret = [0x87; LONGER_SECRET_LENGTH];
    let ticket = store
        .store("agent-crabs-test-longer", &secret, LIFETIME)
        .unwrap();
    let mut read = [0; LONGER_SECRET_LENGTH];
    store.read_into(ticket, &mut read).unwrap();
    assert_eq!(read, secret);
    let mut short = seed(1);
    assert_eq!(
        store.read_into(ticket, &mut short),
        Err(KeyringError::WrongLength(LONGER_SECRET_LENGTH))
    );
    assert_eq!(short, seed(0));
    store.remove(ticket).unwrap();
}
