use std::fs::File;
use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::net::UnixStream;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use rustix::fs::OFlags;
use rustix::process::{Pid, PidfdFlags, pidfd_open};
use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
use rustix::termios::{LocalModes, tcgetattr};

use super::describe::{describe, environment_has_display, pidfd_pid};
use super::present::{Presentation, Window, decide};
use super::sanitize::{MAXIMUM_SHOWN_LENGTH, REPLACEMENT, clean, clean_to};
use super::{serve, tty};
use crate::prompt::BrokerRegistry;
use crate::prompt::protocol::{Answer, KeyDescription, Prompt, PromptKind, Purpose};
use crate::requester::Requester;

const SHORT: Duration = Duration::from_millis(300);
const LONG: Duration = Duration::from_secs(5);
const DESCRIBE_LIMIT: Duration = Duration::from_millis(200);
const TYPING_DELAY: Duration = Duration::from_millis(200);
const INTERRUPT: u8 = 0x03;
const DELETE: u8 = 0x7f;

fn soon(duration: Duration) -> Instant {
    Instant::now() + duration
}

fn own_pidfd() -> OwnedFd {
    let pid = Pid::from_raw(i32::try_from(std::process::id()).unwrap()).unwrap();
    pidfd_open(pid, PidfdFlags::empty()).unwrap()
}

#[test]
fn shown_text_has_no_control_or_format_characters() {
    assert_eq!(clean("ssh\x1b[2Jhost"), format!("ssh{REPLACEMENT}[2Jhost"));
    assert_eq!(
        clean("a\u{202e}b\u{2066}c"),
        format!("a{REPLACEMENT}b{REPLACEMENT}c")
    );
    assert_eq!(
        clean("line\nbreak\r"),
        format!("line{REPLACEMENT}break{REPLACEMENT}")
    );
    assert_eq!(
        clean("zero\u{200b}width\u{feff}"),
        format!("zero{REPLACEMENT}width{REPLACEMENT}")
    );
    assert_eq!(clean("caf\u{e9} \u{4e2d}"), "caf\u{e9} \u{4e2d}");
    assert_eq!(clean_to("abcdef", 3), "abc...");
    let long = "\u{e9}".repeat(MAXIMUM_SHOWN_LENGTH * 2);
    assert_eq!(clean(&long).chars().count(), MAXIMUM_SHOWN_LENGTH + 3);
}

#[test]
fn the_presentation_follows_the_rules() {
    let terminal = Some("/dev/pts/3");
    assert_eq!(decide(true, true, terminal), Presentation::Window);
    assert_eq!(
        decide(true, false, terminal),
        Presentation::Terminal("/dev/pts/3".into())
    );
    assert_eq!(
        decide(false, true, terminal),
        Presentation::Terminal("/dev/pts/3".into())
    );
    assert_eq!(decide(true, false, None), Presentation::Window);
    assert_eq!(decide(false, true, None), Presentation::Unavailable);
}

#[test]
fn processes_are_described_through_their_pidfd() {
    let pidfd = own_pidfd();
    assert_eq!(pidfd_pid(&pidfd), Some(std::process::id()));
    let description = describe(7, &pidfd);
    assert_eq!(description.id, 7);
    let exe = std::fs::read_link("/proc/self/exe").unwrap();
    assert_eq!(description.exe.as_deref(), exe.to_str());
    assert_eq!(
        description.display,
        environment_has_display(std::process::id())
    );

    let mut child = Command::new("sleep").arg("60").spawn().unwrap();
    let child_pid = Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap();
    let child_pidfd = pidfd_open(child_pid, PidfdFlags::empty()).unwrap();
    child.kill().unwrap();
    child.wait().unwrap();
    assert_eq!(pidfd_pid(&child_pidfd), None);
    let ended = describe(8, &child_pidfd);
    assert_eq!(ended.exe, None);
    assert!(!ended.tty_ok);
}

struct Pty {
    master: File,
    path: String,
}

fn pty() -> Pty {
    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC).unwrap();
    grantpt(&master).unwrap();
    unlockpt(&master).unwrap();
    let path = ptsname(&master, Vec::new()).unwrap().into_string().unwrap();
    rustix::fs::fcntl_setfl(&master, OFlags::NONBLOCK).unwrap();
    Pty {
        master: File::from(master),
        path,
    }
}

fn type_later(master: &File, bytes: &'static [u8]) -> thread::JoinHandle<()> {
    let mut master = master.try_clone().unwrap();
    thread::spawn(move || {
        thread::sleep(TYPING_DELAY);
        master.write_all(bytes).unwrap();
    })
}

fn read_available(master: &mut File, until: impl Fn(&str) -> bool) -> String {
    let deadline = soon(LONG);
    let mut text = Vec::new();
    let mut buffer = [0; 1024];
    while !until(&String::from_utf8_lossy(&text)) {
        assert!(
            Instant::now() < deadline,
            "{}",
            String::from_utf8_lossy(&text)
        );
        match master.read(&mut buffer) {
            Ok(count) => text.extend_from_slice(&buffer[..count]),
            Err(_) => thread::sleep(Duration::from_millis(10)),
        }
    }
    String::from_utf8_lossy(&text).into_owned()
}

#[test]
fn a_pin_is_read_from_a_terminal_without_echo() {
    let pty = pty();
    let terminal = tty::open(&pty.path).unwrap();
    let echo_before = tcgetattr(&terminal).unwrap().local_modes;
    assert!(echo_before.contains(LocalModes::ECHO));
    let typing = type_later(&pty.master, b"12\x7f34\r");
    let pin = tty::read_secret(&terminal, 255, &|| false, soon(LONG))
        .unwrap()
        .unwrap();
    typing.join().unwrap();
    assert_eq!(&pin[..], b"134");
    assert_eq!(tcgetattr(&terminal).unwrap().local_modes, echo_before);

    let typing = type_later(&pty.master, &[b'9', INTERRUPT]);
    assert_eq!(
        tty::read_secret(&terminal, 255, &|| false, soon(LONG)).unwrap(),
        None
    );
    typing.join().unwrap();

    let typing = type_later(&pty.master, &[b'1', b'2', b'3', DELETE, b'\n']);
    let short = tty::read_secret(&terminal, 2, &|| false, soon(LONG))
        .unwrap()
        .unwrap();
    typing.join().unwrap();
    assert_eq!(&short[..], b"1");

    let start = Instant::now();
    assert_eq!(
        tty::read_secret(&terminal, 255, &|| true, soon(LONG)).unwrap(),
        None
    );
    assert_eq!(
        tty::read_secret(&terminal, 255, &|| false, soon(SHORT)).unwrap(),
        None
    );
    assert!(start.elapsed() < SHORT + tty::INPUT_SLICE * 2);
    assert_eq!(tcgetattr(&terminal).unwrap().local_modes, echo_before);
}

#[test]
fn only_terminal_paths_of_this_user_are_opened() {
    assert!(tty::open("/etc/passwd").is_err());
    assert!(tty::open("/dev/pts/").is_err());
    assert!(tty::open("/dev/null").is_err());
    assert!(tty::open("/dev/pts/../../etc/passwd").is_err());
}

struct BlockingWindow {
    shown: AtomicBool,
}

impl Window for BlockingWindow {
    fn available(&self) -> bool {
        true
    }

    fn show(&self, _: &Prompt, stopped: &dyn Fn() -> bool) -> Answer {
        self.shown.store(true, Ordering::SeqCst);
        let deadline = soon(LONG);
        while !stopped() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        Answer::Cancelled
    }
}

fn test_prompt(kind: PromptKind, tty: Option<String>, forwarded: bool) -> Prompt {
    Prompt {
        id: 0,
        kind,
        key: KeyDescription {
            comment: "alice@laptop".into(),
            fingerprint: "SHA256:abc".into(),
            algorithm: "ssh-mldsa44-ed25519".into(),
        },
        requester: Requester {
            pid: std::process::id(),
            uid: rustix::process::getuid().as_raw(),
            comm: "ssh\u{202e}".into(),
            argv: vec!["ssh".into(), "host.example".into()],
            ancestors: Vec::new(),
            tty,
        },
        purpose: Purpose::Signature {
            namespace: "git".into(),
        },
        forwarded_via: if forwarded {
            vec!["SHA256:jump".into()]
        } else {
            Vec::new()
        },
    }
}

fn connected(window: Arc<dyn Window>) -> (Arc<BrokerRegistry>, thread::JoinHandle<()>) {
    let (daemon, broker) = UnixStream::pair().unwrap();
    let thread = thread::spawn(move || {
        let _ = serve(broker, window);
    });
    let registry = BrokerRegistry::new();
    registry.register(daemon, soon(LONG)).unwrap();
    (registry, thread)
}

#[test]
fn prompts_without_a_window_or_terminal_are_unavailable() {
    let (registry, _thread) = connected(Arc::new(super::present::NoWindow));
    let answer = registry.prompt(
        test_prompt(PromptKind::Pin { retries: Some(8) }, None, false),
        soon(LONG),
    );
    assert_eq!(answer, Answer::Unavailable);
    let answer = registry.prompt(test_prompt(PromptKind::Touch, None, false), soon(LONG));
    assert_eq!(answer, Answer::Unavailable);
}

#[test]
fn describe_is_answered_while_a_prompt_is_shown() {
    let window = Arc::new(BlockingWindow {
        shown: AtomicBool::new(false),
    });
    let (registry, _thread) = connected(Arc::clone(&window) as Arc<dyn Window>);
    let pending = registry.open_prompt(test_prompt(PromptKind::Pin { retries: None }, None, false));
    let deadline = soon(LONG);
    while !window.shown.load(Ordering::SeqCst) {
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(10));
    }
    let pidfd = own_pidfd();
    let start = Instant::now();
    let description = registry
        .describe(pidfd.as_fd(), soon(DESCRIBE_LIMIT))
        .unwrap();
    assert!(start.elapsed() < DESCRIBE_LIMIT);
    let exe = std::fs::read_link("/proc/self/exe").unwrap();
    assert_eq!(description.exe.as_deref(), exe.to_str());
    drop(pending);
}

#[test]
fn terminal_notices_and_refused_input_are_written_to_the_terminal() {
    let mut pty = pty();
    let (registry, _thread) = connected(Arc::new(super::present::NoWindow));
    let pending = registry.open_prompt(test_prompt(
        PromptKind::Touch,
        Some(pty.path.clone()),
        false,
    ));
    let text = read_available(&mut pty.master, |text| {
        text.contains("Touch the security key.")
    });
    assert!(text.contains("\"ssh\u{fffd}\""), "{text}");
    assert!(text.contains("namespace \"git\""), "{text}");
    assert!(!text.contains('\u{202e}'));
    drop(pending);

    let answer = registry.prompt(
        test_prompt(
            PromptKind::Pin { retries: Some(3) },
            Some(pty.path.clone()),
            true,
        ),
        soon(LONG),
    );
    assert_eq!(answer, Answer::Unavailable);
    let text = read_available(&mut pty.master, |text| text.contains("not possible"));
    assert!(text.contains("forwarded"), "{text}");
    assert!(text.contains("SHA256:jump"), "{text}");

    let answer = registry.prompt(
        test_prompt(PromptKind::Confirm, Some(pty.path.clone()), false),
        soon(LONG),
    );
    assert_eq!(answer, Answer::Unavailable);
    let text = read_available(&mut pty.master, |text| text.contains("not possible"));
    assert!(text.contains("does not use this terminal"), "{text}");
}
