use std::io::Read as _;
use std::os::fd::AsFd as _;
use std::os::unix::process::CommandExt as _;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;

use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};

use super::*;
use crate::agent::purpose::UserAuthentication;
use crate::composite::mldsa44_ed25519::Mldsa44Ed25519Seed;
use crate::daemon::keys::{KeyConstraints, KeySource, SkKey};
use crate::key::{ED25519_ALGORITHM, PublicKey, signature_blob};
use crate::keyfile::{
    Credential, HmacSecretOutput, NewKeyFile, RP_ID, SECRET_LENGTH, SaltSecret, WrapFlags,
};
use crate::sshsig::{HashAlgorithm, SignedData};
use crate::wire::Writer as _;

const PROGRAM: &str = "/run/current-system/sw/bin/ssh";
const OTHER_PROGRAM: &str = "/usr/bin/python3";
const TTY: u32 = 34_816;
const OTHER_TTY: u32 = 34_817;
const LEADER_START: u64 = 4_242;
const LIFETIME: Duration = Duration::from_secs(600);
const SHORT_LIFETIME: Duration = Duration::from_secs(1);
const AFTER_EXPIRY: Duration = Duration::from_millis(2_100);
const SWEEP_TIMEOUT: Duration = Duration::from_secs(5);
const SWEEP_POLL: Duration = Duration::from_millis(50);
const SESSION_ID: &[u8] = b"session identifier";
const OTHER_SESSION_ID: &[u8] = b"other session";
const HOST_SEED: [u8; 32] = [0x11; 32];
const SEED: [u8; SEED_LENGTH] = [0x66; SEED_LENGTH];
const OTHER_SEED: [u8; SEED_LENGTH] = [0x77; SEED_LENGTH];
const LEADER_VARIABLE: &str = "AGENT_CRABS_TICKET_LEADER";
const LEADER_TEST: &str = "daemon::ticket::tests::leader_process";

struct FixedTerminal {
    tty: Mutex<u32>,
    leader: Mutex<OwnedFd>,
    refusal: Mutex<Option<Refusal>>,
}

impl FixedTerminal {
    fn new(leader: OwnedFd) -> Arc<Self> {
        Arc::new(Self {
            tty: Mutex::new(TTY),
            leader: Mutex::new(leader),
            refusal: Mutex::new(None),
        })
    }
}

impl TerminalSource for Arc<FixedTerminal> {
    fn terminal(&self, _pid: u32, _pidfd: BorrowedFd<'_>) -> Result<Terminal, Refusal> {
        if let Some(refusal) = *self.refusal.lock().unwrap() {
            return Err(refusal);
        }
        Ok(Terminal {
            tty: *self.tty.lock().unwrap(),
            session: i32::try_from(std::process::id()).unwrap(),
            leader_start: LEADER_START,
            leader: self.leader.lock().unwrap().try_clone().unwrap(),
        })
    }
}

fn own_pidfd() -> OwnedFd {
    let pid = Pid::from_raw(i32::try_from(std::process::id()).unwrap()).unwrap();
    pidfd_open(pid, PidfdFlags::empty()).unwrap()
}

fn pidfd_of(child: &Child) -> OwnedFd {
    let pid = Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap();
    pidfd_open(pid, PidfdFlags::empty()).unwrap()
}

fn policy() -> TicketPolicy {
    TicketPolicy {
        lifetime: LIFETIME,
        purposes: TicketPurpose::defaults(),
        programs: vec![PROGRAM.into()],
        allow_forwarded: false,
    }
}

fn tickets_with(policy: TicketPolicy, terminal: &Arc<FixedTerminal>) -> Tickets {
    Tickets::start(
        policy,
        TicketStore::open().unwrap(),
        Box::new(Arc::clone(terminal)),
    )
    .unwrap()
}

fn composite_key(seed: &[u8; SEED_LENGTH], confirm: bool) -> LoadedKey {
    let salt_secret = SaltSecret::from_bytes(&[0x55; SECRET_LENGTH]);
    let new = NewKeyFile::new(&salt_secret).unwrap();
    let pending = new.prepare_wrap(&salt_secret).unwrap();
    let credential = Credential {
        rp_id: RP_ID.into(),
        credential_id: vec![1; 16].into(),
        flags: WrapFlags::new(false, false),
        aaguid: [0; 16],
        label: "Test Key".into(),
    };
    let output = HmacSecretOutput::from_bytes(&[7; SECRET_LENGTH]);
    let file = new
        .finish(
            &Mldsa44Ed25519Seed::from_bytes(seed),
            "ticket@test",
            vec![(credential, pending, output)],
        )
        .unwrap();
    LoadedKey {
        public_key: PublicKey::MlDsa44Ed25519(file.public_key().clone()),
        comment: file.comment().to_owned(),
        stored: StoredKey::MlDsa44Ed25519(Box::new(file)),
        source: KeySource::State,
        path: PathBuf::new(),
        constraints: KeyConstraints {
            confirm,
            expires: None,
            ..KeyConstraints::default()
        },
    }
}

fn sk_key() -> LoadedKey {
    LoadedKey {
        public_key: PublicKey::SkEd25519 {
            key: [3; 32],
            application: "ssh:".into(),
        },
        comment: "sk@test".into(),
        stored: StoredKey::Sk(SkKey {
            application: "ssh:".into(),
            flags: 1,
            key_handle: vec![4; 16].into(),
        }),
        source: KeySource::Runtime,
        path: PathBuf::new(),
        constraints: KeyConstraints::default(),
    }
}

fn signature_purpose(namespace: &str) -> SignPurpose<'_> {
    SignPurpose::Signature(SignedData {
        namespace,
        hash_algorithm: HashAlgorithm::Sha512,
        hash: &[0; 64],
    })
}

fn login_purpose(session_id: &[u8]) -> SignPurpose<'_> {
    SignPurpose::UserAuthentication(UserAuthentication {
        session_id,
        user: b"alice",
        host_key: None,
    })
}

fn bind_contents(session_id: &[u8], forwarded: bool) -> Vec<u8> {
    use ed25519_dalek::Signer as _;
    let key = ed25519_dalek::SigningKey::from_bytes(&HOST_SEED);
    let blob = PublicKey::Ed25519(key.verifying_key().to_bytes()).to_blob();
    let signature = signature_blob(ED25519_ALGORITHM, &key.sign(session_id).to_bytes());
    let mut contents = Vec::new();
    contents.put_string(&blob);
    contents.put_string(session_id);
    contents.put_string(&signature);
    contents.put_u8(u8::from(forwarded));
    contents
}

fn bound_session(session_id: &[u8], forwarded: bool) -> Session {
    let mut session = Session::default();
    session.bind(&bind_contents(session_id, forwarded)).unwrap();
    session
}

fn host_fingerprint() -> Fingerprint {
    let key = ed25519_dalek::SigningKey::from_bytes(&HOST_SEED);
    PublicKey::Ed25519(key.verifying_key().to_bytes()).fingerprint()
}

fn description(program: &str, tty_ok: bool) -> Description {
    Description {
        id: 1,
        exe: Some(program.into()),
        display: false,
        tty_ok,
    }
}

fn prepare(
    tickets: &Tickets,
    key: &LoadedKey,
    purpose: &SignPurpose<'_>,
    session: &Session,
    broker: Option<Description>,
) -> Result<Prepared, Refusal> {
    let pidfd = own_pidfd();
    tickets.prepare(
        &TicketRequest {
            key,
            fingerprint: key.public_key.fingerprint(),
            purpose,
            session,
            pid: std::process::id(),
            pidfd: pidfd.as_fd(),
        },
        || broker,
    )
}

fn prepare_ok(tickets: &Tickets, key: &LoadedKey) -> Prepared {
    prepare(
        tickets,
        key,
        &signature_purpose("git"),
        &Session::default(),
        Some(description(PROGRAM, true)),
    )
    .unwrap()
}

fn leader() -> Child {
    Command::new(std::env::current_exe().unwrap())
        .args([LEADER_TEST, "--exact", "--test-threads", "1"])
        .env(LEADER_VARIABLE, "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap()
}

fn wait_until_empty(tickets: &Tickets) -> bool {
    let deadline = Instant::now() + SWEEP_TIMEOUT;
    while Instant::now() < deadline {
        if tickets.is_empty() {
            return true;
        }
        thread::sleep(SWEEP_POLL);
    }
    false
}

#[test]
fn leader_process() {
    if std::env::var_os(LEADER_VARIABLE).is_some() {
        let mut input = Vec::new();
        let _ = std::io::stdin().read_to_end(&mut input);
    }
}

#[test]
fn purposes_are_parsed() {
    assert_eq!(
        TicketPurpose::parse("userauth"),
        Some(TicketPurpose::UserAuthentication(None))
    );
    assert_eq!(
        TicketPurpose::parse("userauth:SHA256:abc"),
        Some(TicketPurpose::UserAuthentication(Some("SHA256:abc".into())))
    );
    assert_eq!(
        TicketPurpose::parse("sshsig"),
        Some(TicketPurpose::Signature(None))
    );
    assert_eq!(
        TicketPurpose::parse("sshsig:git"),
        Some(TicketPurpose::Signature(Some("git".into())))
    );
    for text in ["", "login", "sshsig:", "userauth:", "SSHSIG"] {
        assert_eq!(TicketPurpose::parse(text), None, "{text}");
    }
}

#[test]
fn purposes_permit_only_their_requests() {
    let git = signature_purpose("git");
    let file = signature_purpose("file");
    let login = login_purpose(SESSION_ID);
    let host = Some(host_fingerprint());
    let any_signature = TicketPurpose::Signature(None);
    let git_only = TicketPurpose::Signature(Some("git".into()));
    let any_login = TicketPurpose::UserAuthentication(None);
    let one_host = TicketPurpose::UserAuthentication(Some(host_fingerprint().to_string()));
    let other_host = TicketPurpose::UserAuthentication(Some("SHA256:other".into()));
    assert!(any_signature.permits(&git, None));
    assert!(git_only.permits(&git, None));
    assert!(!git_only.permits(&file, None));
    assert!(!any_signature.permits(&login, host));
    assert!(any_login.permits(&login, host));
    assert!(one_host.permits(&login, host));
    assert!(!one_host.permits(&login, None));
    assert!(!other_host.permits(&login, host));
    assert!(!any_login.permits(&git, None));
    assert!(!any_login.permits(&SignPurpose::Unknown, None));
}

#[test]
fn options_give_a_policy() {
    assert_eq!(TicketOptions::default().policy(), Ok(None));
    let mut options = TicketOptions {
        minutes: Some(0),
        programs: vec![PROGRAM.into()],
        ..TicketOptions::default()
    };
    assert_eq!(options.policy(), Ok(None));
    options.minutes = Some(MAXIMUM_TICKET_MINUTES + 1);
    assert_eq!(options.policy(), Err(OptionsError::TooLong));
    options.minutes = Some(MAXIMUM_TICKET_MINUTES);
    let policy = options.policy().unwrap().unwrap();
    assert_eq!(policy.lifetime, Duration::from_secs(3_600));
    assert_eq!(policy.purposes, TicketPurpose::defaults());
    assert!(!policy.allow_forwarded);
    options.programs.clear();
    assert_eq!(options.policy(), Err(OptionsError::NoProgram));
}

#[test]
fn only_local_connections_get_tickets() {
    let policy = policy();
    let git = signature_purpose("git");
    let login = login_purpose(SESSION_ID);
    assert_eq!(
        connection_host(&policy, &Session::default(), &git),
        Ok(None)
    );
    assert_eq!(
        connection_host(&policy, &Session::default(), &login),
        Err(Refusal::NoBind)
    );
    let local = bound_session(SESSION_ID, false);
    assert_eq!(
        connection_host(&policy, &local, &login),
        Ok(Some(host_fingerprint()))
    );
    assert_eq!(
        connection_host(&policy, &local, &login_purpose(OTHER_SESSION_ID)),
        Err(Refusal::NoBind)
    );
    assert_eq!(
        connection_host(&policy, &local, &SignPurpose::Unknown),
        Err(Refusal::Purpose)
    );
    let mut forwarded = bound_session(OTHER_SESSION_ID, true);
    forwarded.bind(&bind_contents(SESSION_ID, false)).unwrap();
    assert_eq!(
        connection_host(&policy, &forwarded, &login),
        Err(Refusal::Forwarded)
    );
    assert_eq!(
        connection_host(&policy, &forwarded, &git),
        Err(Refusal::Forwarded)
    );
    let relaxed = TicketPolicy {
        allow_forwarded: true,
        ..policy.clone()
    };
    assert_eq!(
        connection_host(&relaxed, &forwarded, &login),
        Ok(Some(host_fingerprint()))
    );
    let mut failed = Session::default();
    let mut broken = bind_contents(SESSION_ID, false);
    let signature_byte = broken.len() - 2;
    broken[signature_byte] ^= 1;
    assert!(failed.bind(&broken).is_err());
    assert_eq!(
        connection_host(&relaxed, &failed, &git),
        Err(Refusal::FailedBind)
    );
}

#[test]
fn prepare_checks_the_key_the_program_and_the_terminal() {
    let terminal = FixedTerminal::new(own_pidfd());
    let tickets = tickets_with(policy(), &terminal);
    let key = composite_key(&SEED, false);
    let git = signature_purpose("git");
    let session = Session::default();
    let refused = |key: &LoadedKey, broker| prepare(&tickets, key, &git, &session, broker);
    assert_eq!(
        refused(&sk_key(), Some(description(PROGRAM, true))).unwrap_err(),
        Refusal::NotEncrypted
    );
    assert_eq!(
        refused(
            &composite_key(&SEED, true),
            Some(description(PROGRAM, true))
        )
        .unwrap_err(),
        Refusal::Confirm
    );
    assert_eq!(refused(&key, None).unwrap_err(), Refusal::NoBroker);
    assert_eq!(
        refused(&key, Some(description(OTHER_PROGRAM, true))).unwrap_err(),
        Refusal::Program
    );
    assert_eq!(
        refused(&key, Some(description(PROGRAM, false))).unwrap_err(),
        Refusal::OtherTerminal
    );
    let no_program = Some(Description {
        id: 1,
        exe: None,
        display: false,
        tty_ok: true,
    });
    assert_eq!(refused(&key, no_program).unwrap_err(), Refusal::Program);
    for refusal in [Refusal::NoTerminal, Refusal::Traced, Refusal::Gone] {
        *terminal.refusal.lock().unwrap() = Some(refusal);
        assert_eq!(
            refused(&key, Some(description(PROGRAM, true))).unwrap_err(),
            refusal
        );
    }
    *terminal.refusal.lock().unwrap() = None;
    assert!(refused(&key, Some(description(PROGRAM, true))).is_ok());
    let git_only = TicketPolicy {
        purposes: vec![TicketPurpose::Signature(Some("git".into()))],
        ..policy()
    };
    let restricted = tickets_with(git_only, &terminal);
    assert_eq!(
        prepare(
            &restricted,
            &key,
            &signature_purpose("file"),
            &session,
            Some(description(PROGRAM, true))
        )
        .unwrap_err(),
        Refusal::Purpose
    );
}

#[test]
fn a_granted_ticket_is_only_for_its_terminal_and_key() {
    let terminal = FixedTerminal::new(own_pidfd());
    let tickets = tickets_with(policy(), &terminal);
    let key = composite_key(&SEED, false);
    let other_key = composite_key(&OTHER_SEED, false);
    let prepared = prepare_ok(&tickets, &key);
    assert!(tickets.take(&prepared).is_none());
    assert!(tickets.grant(&prepared, &SEED));
    assert_eq!(*tickets.take(&prepare_ok(&tickets, &key)).unwrap(), SEED);
    assert!(tickets.take(&prepare_ok(&tickets, &other_key)).is_none());
    *terminal.tty.lock().unwrap() = OTHER_TTY;
    assert!(tickets.take(&prepare_ok(&tickets, &key)).is_none());
    *terminal.tty.lock().unwrap() = TTY;
    assert_eq!(tickets.len(), 1);
}

#[test]
fn forget_removes_the_matching_tickets() {
    let terminal = FixedTerminal::new(own_pidfd());
    let tickets = tickets_with(policy(), &terminal);
    let key = composite_key(&SEED, false);
    let other_key = composite_key(&OTHER_SEED, false);
    let session = i32::try_from(std::process::id()).unwrap();
    assert!(tickets.grant(&prepare_ok(&tickets, &key), &SEED));
    assert!(tickets.grant(&prepare_ok(&tickets, &other_key), &OTHER_SEED));
    assert_eq!(tickets.forget_key(other_key.public_key.fingerprint()), 1);
    assert!(tickets.take(&prepare_ok(&tickets, &other_key)).is_none());
    assert_eq!(tickets.forget_terminal(OTHER_TTY, session), 0);
    assert_eq!(tickets.forget_terminal(TTY, session), 1);
    assert!(tickets.take(&prepare_ok(&tickets, &key)).is_none());
    assert!(tickets.grant(&prepare_ok(&tickets, &key), &SEED));
    assert!(tickets.grant(&prepare_ok(&tickets, &other_key), &OTHER_SEED));
    assert_eq!(tickets.forget_all(), 2);
    assert!(tickets.is_empty());
}

#[test]
fn a_request_from_before_forget_gets_no_ticket() {
    let terminal = FixedTerminal::new(own_pidfd());
    let tickets = tickets_with(policy(), &terminal);
    let key = composite_key(&SEED, false);
    let early = prepare_ok(&tickets, &key);
    tickets.forget_all();
    assert!(!tickets.grant(&early, &SEED));
    assert!(tickets.is_empty());
    assert!(tickets.grant(&prepare_ok(&tickets, &key), &SEED));
    let early = prepare_ok(&tickets, &key);
    tickets.forget_key(key.public_key.fingerprint());
    assert!(tickets.grant(&prepare_ok(&tickets, &key), &SEED));
    assert!(tickets.take(&early).is_none());
}

#[test]
fn a_ticket_expires() {
    let terminal = FixedTerminal::new(own_pidfd());
    let short = TicketPolicy {
        lifetime: SHORT_LIFETIME,
        ..policy()
    };
    let tickets = tickets_with(short, &terminal);
    let key = composite_key(&SEED, false);
    assert!(tickets.grant(&prepare_ok(&tickets, &key), &SEED));
    assert!(tickets.take(&prepare_ok(&tickets, &key)).is_some());
    thread::sleep(AFTER_EXPIRY);
    assert!(tickets.take(&prepare_ok(&tickets, &key)).is_none());
    assert!(tickets.is_empty());
}

#[test]
fn a_ticket_ends_with_the_session_leader() {
    let mut child = leader();
    let terminal = FixedTerminal::new(pidfd_of(&child));
    let tickets = tickets_with(policy(), &terminal);
    let key = composite_key(&SEED, false);
    let prepared = prepare_ok(&tickets, &key);
    assert!(tickets.grant(&prepared, &SEED));
    assert!(tickets.take(&prepared).is_some());
    drop(child.stdin.take());
    child.wait().unwrap();
    assert!(wait_until_empty(&tickets), "the watcher kept the ticket");
    assert!(tickets.take(&prepared).is_none());
}

#[test]
fn a_ticket_of_a_dead_leader_is_not_granted() {
    let mut child = leader();
    let terminal = FixedTerminal::new(pidfd_of(&child));
    let tickets = tickets_with(policy(), &terminal);
    let key = composite_key(&SEED, false);
    let prepared = prepare_ok(&tickets, &key);
    drop(child.stdin.take());
    child.wait().unwrap();
    assert!(!tickets.grant(&prepared, &SEED));
    assert!(tickets.is_empty());
}

#[test]
fn the_tracer_field_is_read() {
    assert!(!is_traced("Name:\tssh\nTracerPid:\t0\nUid:\t1000\n"));
    assert!(is_traced("Name:\tssh\nTracerPid:\t4711\n"));
    assert!(is_traced("Name:\tssh\n"));
}

#[test]
fn the_test_process_is_not_traced() {
    assert!(!is_traced(&read_status(std::process::id()).unwrap()));
}

const TERMINAL_VARIABLE: &str = "AGENT_CRABS_TICKET_TERMINAL";
const TERMINAL_TEST: &str = "daemon::ticket::tests::a_real_terminal_session_is_described";
const CHILD_PASSED: &str = "test result: ok. 1 passed";

#[test]
fn a_real_terminal_session_is_described() {
    if let Some(path) = std::env::var_os(TERMINAL_VARIABLE) {
        rustix::process::setsid().unwrap();
        let _controlling = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .unwrap();
        let own = std::process::id();
        let terminal = ProcTerminals.terminal(own, own_pidfd().as_fd()).unwrap();
        let stat = ProcessStat::read(own).unwrap();
        assert_ne!(terminal.tty, NO_TERMINAL);
        assert_eq!(terminal.tty, stat.tty);
        assert_eq!(terminal.session, i32::try_from(own).unwrap());
        assert_eq!(terminal.leader_start, stat.start_time);
        assert!(is_alive(&terminal.leader));
        return;
    }
    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC).unwrap();
    grantpt(&master).unwrap();
    unlockpt(&master).unwrap();
    let path = ptsname(&master, Vec::new()).unwrap().into_string().unwrap();
    let output = Command::new(std::env::current_exe().unwrap())
        .args([TERMINAL_TEST, "--exact", "--test-threads", "1"])
        .env(TERMINAL_VARIABLE, path)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{stdout}");
    assert!(stdout.contains(CHILD_PASSED), "{stdout}");
}

#[test]
fn only_the_foreground_process_group_is_in_the_foreground() {
    let foreground = ProcessStat {
        ppid: 1,
        process_group: 40,
        session: 30,
        tty: TTY,
        terminal_process_group: 40,
        start_time: LEADER_START,
    };
    assert!(in_foreground(&foreground));
    let background = ProcessStat {
        terminal_process_group: 41,
        ..foreground
    };
    assert!(!in_foreground(&background));
    assert_eq!(
        Refusal::Background.to_string(),
        "the program isn't in the foreground of its terminal"
    );
}

const BACKGROUND_TEST: &str = "daemon::ticket::tests::a_background_process_gets_no_ticket";
const BACKGROUND_VARIABLE: &str = "AGENT_CRABS_TICKET_BACKGROUND";

#[test]
fn a_background_process_gets_no_ticket() {
    if let Some(path) = std::env::var_os(BACKGROUND_VARIABLE) {
        rustix::process::setsid().unwrap();
        let _controlling = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .unwrap();
        let own = std::process::id();
        assert!(ProcTerminals.terminal(own, own_pidfd().as_fd()).is_ok());
        let mut background = Command::new(std::env::current_exe().unwrap())
            .args([LEADER_TEST, "--exact", "--test-threads", "1"])
            .env(LEADER_VARIABLE, "1")
            .env_remove(BACKGROUND_VARIABLE)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .process_group(0)
            .spawn()
            .unwrap();
        let pid = background.id();
        let pidfd = pidfd_open(
            Pid::from_raw(i32::try_from(pid).unwrap()).unwrap(),
            PidfdFlags::empty(),
        )
        .unwrap();
        let refused = ProcTerminals.terminal(pid, pidfd.as_fd());
        drop(background.stdin.take());
        background.wait().unwrap();
        assert!(matches!(refused, Err(Refusal::Background)));
        return;
    }
    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC).unwrap();
    grantpt(&master).unwrap();
    unlockpt(&master).unwrap();
    let path = ptsname(&master, Vec::new()).unwrap().into_string().unwrap();
    let output = Command::new(std::env::current_exe().unwrap())
        .args([BACKGROUND_TEST, "--exact", "--test-threads", "1"])
        .env(BACKGROUND_VARIABLE, path)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{stdout}");
    assert!(stdout.contains(CHILD_PASSED), "{stdout}");
}

#[test]
fn secrets_of_each_key_type_are_taken_only_with_their_length() {
    const MLDSA87_P384_SECRET_LENGTH: usize = crate::composite::mldsa87_p384::SECRET_LENGTH;
    const MLDSA87_P384_SECRET: [u8; MLDSA87_P384_SECRET_LENGTH] =
        [0x87; MLDSA87_P384_SECRET_LENGTH];
    let terminal = FixedTerminal::new(own_pidfd());
    let tickets = tickets_with(policy(), &terminal);
    let key = composite_key(&SEED, false);
    assert!(tickets.grant_secret(&prepare_ok(&tickets, &key), &MLDSA87_P384_SECRET));
    let mut secret = [0; MLDSA87_P384_SECRET_LENGTH];
    assert!(tickets.take_secret(&prepare_ok(&tickets, &key), &mut secret));
    assert_eq!(secret, MLDSA87_P384_SECRET);
    let mut seed = [1; SEED_LENGTH];
    assert!(!tickets.take_secret(&prepare_ok(&tickets, &key), &mut seed));
    assert_eq!(seed, [0; SEED_LENGTH]);
    assert!(tickets.is_empty());
    assert!(!tickets.take_secret(&prepare_ok(&tickets, &key), &mut secret));
}
