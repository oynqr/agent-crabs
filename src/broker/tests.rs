use std::fs::File;
use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::net::UnixListener;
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

use std::ffi::OsString;
use std::path::PathBuf;

use zeroize::Zeroizing;

use super::dbus::{Environment, filter_environment, has_display};
use super::describe::{describe, environment_has_display, pidfd_pid};
use super::notices::NotificationId;
use super::present::{
    DEVICE_MISSING_SUMMARY, NoNotifier, NoWindow, Notifier, PIN_IN_WINDOW, Presentation, Presenter,
    TICKET_SUMMARY, WINDOW_FAILED, Window, decide, escape_markup,
};
use super::sanitize::{MAXIMUM_SHOWN_LENGTH, REPLACEMENT, clean, clean_to};
use super::window::{ChildWindow, EnvironmentSource, RecentEnvironment};
use super::{Writer, serve, tty};
use crate::prompt::BrokerRegistry;
use crate::prompt::frame::{read_frame, write_frame};
use crate::prompt::protocol::{
    Answer, BrokerMessage, DaemonMessage, KeyDescription, Prompt, PromptKind, Purpose, TicketUse,
    WindowRequest, WindowText,
};
use crate::requester::Requester;

const SHORT: Duration = Duration::from_millis(300);
const LONG: Duration = Duration::from_secs(5);
const SHOWN_NOTIFICATION: NotificationId = 7;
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

struct Holder {
    child: std::process::Child,
    pidfd: OwnedFd,
}

impl Holder {
    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn spawn(command: &mut Command, pty: &Pty) -> Self {
        let terminal = tty::open(&pty.path).unwrap();
        let child = command
            .stdin(std::process::Stdio::from(terminal))
            .spawn()
            .unwrap();
        let pid = Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap();
        let pidfd = pidfd_open(pid, PidfdFlags::empty()).unwrap();
        Self { child, pidfd }
    }
}

impl Drop for Holder {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn holder(pty: &Pty) -> Holder {
    Holder::spawn(Command::new("sleep").arg("60"), pty)
}

fn held_prompt(kind: PromptKind, pty: &Pty, holder: &Holder, forwarded: bool) -> Prompt {
    let mut prompt = test_prompt(kind, Some(pty.path.clone()), forwarded);
    prompt.requester.pid = holder.pid();
    prompt
}

fn assert_silent(master: &mut File) {
    thread::sleep(SHORT);
    let mut buffer = [0; 64];
    assert!(master.read(&mut buffer).is_err());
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

    fn show(
        &self,
        _: &Prompt,
        _: &WindowText,
        shown: &dyn Fn(),
        stopped: &dyn Fn() -> bool,
    ) -> Answer {
        self.shown.store(true, Ordering::SeqCst);
        shown();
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
            arguments_truncated: false,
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
        let _ = serve(broker, window, Arc::new(NoNotifier));
    });
    let registry = BrokerRegistry::new();
    registry.register(daemon, soon(LONG)).unwrap();
    (registry, thread)
}

#[test]
fn prompts_without_a_window_or_terminal_are_unavailable() {
    let (registry, _thread) = connected(Arc::new(NoWindow));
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
    let holder = holder(&pty);
    let (registry, _thread) = connected(Arc::new(NoWindow));
    let pending = registry.open_prompt_for(
        held_prompt(PromptKind::Touch, &pty, &holder, false),
        Some(holder.pidfd.as_fd()),
    );
    let text = read_available(&mut pty.master, |text| {
        text.contains("Touch the security key.")
    });
    assert!(text.contains("\"ssh\u{fffd}\""), "{text}");
    assert!(text.contains("namespace \"git\""), "{text}");
    assert!(!text.contains('\u{202e}'));
    drop(pending);

    let answer = registry
        .open_prompt_for(
            held_prompt(PromptKind::Pin { retries: Some(3) }, &pty, &holder, true),
            Some(holder.pidfd.as_fd()),
        )
        .wait(soon(LONG));
    assert_eq!(answer, Answer::Unavailable);
    let text = read_available(&mut pty.master, |text| text.contains("can't accept input"));
    assert!(text.contains("forwarded"), "{text}");
    assert!(text.contains("SHA256:jump"), "{text}");

    let answer = registry
        .open_prompt_for(
            held_prompt(PromptKind::Confirm, &pty, &holder, false),
            Some(holder.pidfd.as_fd()),
        )
        .wait(soon(LONG));
    assert_eq!(answer, Answer::Unavailable);
    let text = read_available(&mut pty.master, |text| text.contains("can't accept input"));
    assert!(text.contains("doesn't use this terminal"), "{text}");
}

#[test]
fn a_terminal_that_the_requester_does_not_hold_is_not_used() {
    let mut pty = pty();
    let holder = holder(&pty);
    assert!(tty::open_for(holder.pid(), &pty.path).is_ok());
    assert!(tty::open_for(std::process::id(), &pty.path).is_err());
    let (registry, _thread) = connected(Arc::new(NoWindow));
    for kind in [PromptKind::Touch, PromptKind::Pin { retries: None }] {
        let answer = registry.prompt(test_prompt(kind, Some(pty.path.clone()), false), soon(LONG));
        assert_eq!(answer, Answer::Unavailable);
    }
    let (fallback, _peer) = presenter(Arc::new(NoWindow), Arc::new(NoNotifier));
    fallback.ticket_used(&ticket(Some(pty.path.clone())));
    assert_silent(&mut pty.master);
}

#[test]
fn only_allowed_variables_reach_the_window() {
    let entries: Vec<String> = [
        "WAYLAND_DISPLAY=wayland-0",
        "LD_PRELOAD=/tmp/evil.so",
        "LC_ALL=C.UTF-8",
        "LC_=x",
        "PATH=/tmp",
        "DISPLAY=:0",
        "DISPLAY=:1",
        "noequals",
        "QT_PLUGIN_PATH=/tmp",
    ]
    .iter()
    .map(|entry| (*entry).to_owned())
    .collect();
    let environment = filter_environment(&entries);
    assert_eq!(
        environment,
        vec![
            ("WAYLAND_DISPLAY".to_owned(), "wayland-0".to_owned()),
            ("LC_ALL".to_owned(), "C.UTF-8".to_owned()),
            ("DISPLAY".to_owned(), ":1".to_owned()),
        ]
    );
    assert!(has_display(&environment));
    assert!(!has_display(&[("DISPLAY".to_owned(), String::new())]));
    assert!(!has_display(&[("LANG".to_owned(), "C".to_owned())]));
}

struct FixedEnvironment(Option<Environment>);

impl EnvironmentSource for FixedEnvironment {
    fn environment(&self) -> Option<Environment> {
        self.0.clone()
    }
}

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("agent-crabs-window-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn graphical() -> Environment {
    let mut environment = vec![("WAYLAND_DISPLAY".to_owned(), "wayland-test".to_owned())];
    if let Some(path) = std::env::var_os("PATH") {
        environment.push(("PATH".to_owned(), path.into_string().unwrap()));
    }
    environment
}

const WINDOW_TEXT: &str = "agent-crabs: the program \"ssh\" asks to use a key.";

fn window_text() -> WindowText {
    WindowText {
        summary: WINDOW_TEXT.into(),
        details: Vec::new(),
    }
}

fn script_window(
    script: &str,
    arguments: &[&std::path::Path],
    environment: Option<Environment>,
) -> ChildWindow {
    let mut all = vec![
        OsString::from("-c"),
        OsString::from(script),
        OsString::from("sh"),
    ];
    all.extend(
        arguments
            .iter()
            .map(|argument| argument.as_os_str().to_owned()),
    );
    ChildWindow {
        program: PathBuf::from("sh"),
        arguments: all,
        source: Arc::new(FixedEnvironment(environment)),
        own_environment: vec![
            ("XDG_CACHE_HOME".into(), "/cache/test".into()),
            ("QT_PLUGIN_PATH".into(), "/plugins/test".into()),
        ],
        timeout: LONG,
        activator: Arc::new(super::kwin::NoActivator),
    }
}

fn answer_file(scratch: &Scratch, id: u32, answer: Answer) -> PathBuf {
    let path = scratch.0.join(format!("answer-{id}"));
    let mut bytes = Vec::new();
    write_frame(&mut bytes, &BrokerMessage::Answer { id, answer }.encode()).unwrap();
    std::fs::write(&path, bytes).unwrap();
    path
}

#[test]
fn the_window_child_gets_the_prompt_and_gives_the_answer() {
    let scratch = Scratch::new("answer");
    let mut prompt = test_prompt(PromptKind::Pin { retries: Some(5) }, None, false);
    prompt.id = 41;
    let answer = answer_file(&scratch, 41, Answer::Pin(Zeroizing::new(b"2468".to_vec())));
    let request = scratch.0.join("request");
    let environment = scratch.0.join("environment");
    let window = script_window(
        "cat > \"$1\"; env > \"$3\"; cat \"$2\"",
        &[&request, &answer, &environment],
        Some(graphical()),
    );
    assert!(window.available());
    assert_eq!(
        window.show(&prompt, &window_text(), &|| {}, &|| false),
        Answer::Pin(Zeroizing::new(b"2468".to_vec()))
    );
    let request = std::fs::read(&request).unwrap();
    let frame = read_frame(&mut &request[..]).unwrap().unwrap();
    assert_eq!(
        WindowRequest::decode(&frame).unwrap(),
        WindowRequest {
            id: 41,
            kind: PromptKind::Pin { retries: Some(5) },
            text: window_text(),
        }
    );
    let environment = std::fs::read_to_string(&environment).unwrap();
    assert!(
        environment.contains("WAYLAND_DISPLAY=wayland-test\n"),
        "{environment}"
    );
    assert!(
        environment.contains("XDG_CACHE_HOME=/cache/test\n"),
        "{environment}"
    );
    assert!(
        environment.contains("QT_PLUGIN_PATH=/plugins/test\n"),
        "{environment}"
    );
    assert!(
        !environment.lines().any(|line| line.starts_with("HOME=")),
        "{environment}"
    );

    let other = answer_file(&scratch, 40, Answer::Approved);
    let window = script_window("cat > /dev/null; cat \"$1\"", &[&other], Some(graphical()));
    assert_eq!(
        window.show(&prompt, &window_text(), &|| {}, &|| false),
        Answer::Unavailable
    );

    let window = script_window("cat \"$1\" \"$1\"", &[&answer], Some(graphical()));
    assert_eq!(
        window.show(&prompt, &window_text(), &|| {}, &|| false),
        Answer::Unavailable
    );

    let window = script_window("exit 3", &[], Some(graphical()));
    assert_eq!(
        window.show(&prompt, &window_text(), &|| {}, &|| false),
        Answer::Unavailable
    );
}

#[test]
fn a_window_without_a_display_is_not_available() {
    let window = script_window("exit 0", &[], None);
    assert!(!window.available());
    let window = script_window("exit 0", &[], Some(vec![("LANG".into(), "C".into())]));
    assert!(!window.available());
    let prompt = test_prompt(PromptKind::Touch, None, false);
    assert_eq!(
        window.show(&prompt, &window_text(), &|| {}, &|| false),
        Answer::Unavailable
    );
}

#[test]
fn a_closed_or_late_window_is_stopped() {
    let prompt = test_prompt(PromptKind::Confirm, None, false);
    let window = script_window("exec sleep 60", &[], Some(graphical()));
    let closed = AtomicBool::new(false);
    let start = Instant::now();
    let answer = thread::scope(|scope| {
        scope.spawn(|| {
            thread::sleep(SHORT);
            closed.store(true, Ordering::SeqCst);
        });
        window.show(&prompt, &window_text(), &|| {}, &|| {
            closed.load(Ordering::SeqCst)
        })
    });
    assert_eq!(answer, Answer::Cancelled);
    assert!(start.elapsed() < LONG);

    let mut window = script_window("exec sleep 60", &[], Some(graphical()));
    window.timeout = SHORT;
    let start = Instant::now();
    assert_eq!(
        window.show(&prompt, &window_text(), &|| {}, &|| false),
        Answer::Cancelled
    );
    assert!(start.elapsed() < LONG);
}

struct CountingNotifier {
    accept: bool,
    bodies: std::sync::Mutex<Vec<String>>,
}

impl Notifier for CountingNotifier {
    fn notify(
        &self,
        summary: &str,
        body: &str,
        _: Option<NotificationId>,
    ) -> Option<NotificationId> {
        assert_eq!(summary, TICKET_SUMMARY);
        self.bodies.lock().unwrap().push(body.to_owned());
        self.accept.then_some(SHOWN_NOTIFICATION)
    }
}

fn presenter(window: Arc<dyn Window>, notifier: Arc<dyn Notifier>) -> (Presenter, UnixStream) {
    let (ours, theirs) = UnixStream::pair().unwrap();
    (
        Presenter::new(
            window,
            notifier,
            Arc::new(Writer(std::sync::Mutex::new(ours))),
        ),
        theirs,
    )
}

fn ticket(tty: Option<String>) -> TicketUse {
    let prompt = test_prompt(PromptKind::Touch, tty, false);
    held_ticket(prompt)
}

fn held_ticket(prompt: Prompt) -> TicketUse {
    TicketUse {
        key: prompt.key,
        requester: prompt.requester,
        purpose: prompt.purpose,
    }
}

#[test]
fn a_ticket_use_is_a_notification_or_a_terminal_line() {
    let mut pty = pty();
    let holder = holder(&pty);
    let notifier = Arc::new(CountingNotifier {
        accept: true,
        bodies: std::sync::Mutex::new(Vec::new()),
    });
    let (shown, _peer) = presenter(
        Arc::new(NoWindow),
        Arc::clone(&notifier) as Arc<dyn Notifier>,
    );
    shown.ticket_used(&held_ticket(held_prompt(
        PromptKind::Touch,
        &pty,
        &holder,
        false,
    )));
    let bodies = notifier.bodies.lock().unwrap().clone();
    assert_eq!(bodies.len(), 1);
    assert!(bodies[0].contains("\"ssh\u{fffd}\""), "{}", bodies[0]);
    assert!(bodies[0].contains("namespace \"git\""), "{}", bodies[0]);
    assert_silent(&mut pty.master);

    let refusing = Arc::new(CountingNotifier {
        accept: false,
        bodies: std::sync::Mutex::new(Vec::new()),
    });
    let (fallback, _peer) = presenter(Arc::new(NoWindow), refusing);
    fallback.ticket_used(&held_ticket(held_prompt(
        PromptKind::Touch,
        &pty,
        &holder,
        false,
    )));
    let text = read_available(&mut pty.master, |text| text.contains("without a prompt"));
    assert!(
        text.contains("agent-crabs: The key \"alice@laptop\""),
        "{text}"
    );
}

#[test]
fn a_pin_in_the_window_is_announced_on_the_terminal() {
    let mut pty = pty();
    let holder = holder(&pty);
    let window = Arc::new(BlockingWindow {
        shown: AtomicBool::new(false),
    });
    let (registry, _thread) = connected(Arc::clone(&window) as Arc<dyn Window>);
    let pending = registry.open_prompt_for(
        held_prompt(PromptKind::Pin { retries: None }, &pty, &holder, false),
        Some(holder.pidfd.as_fd()),
    );
    let text = read_available(&mut pty.master, |text| text.contains(PIN_IN_WINDOW));
    assert!(!text.contains("Enter the PIN"), "{text}");
    let deadline = soon(LONG);
    while !window.shown.load(Ordering::SeqCst) {
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(10));
    }
    drop(pending);
}

struct CountingEnvironment {
    environment: Option<Environment>,
    calls: std::sync::atomic::AtomicUsize,
}

impl EnvironmentSource for CountingEnvironment {
    fn environment(&self) -> Option<Environment> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.environment.clone()
    }
}

#[test]
fn one_prompt_asks_for_the_environment_once() {
    for environment in [None, Some(graphical())] {
        let counting = Arc::new(CountingEnvironment {
            environment,
            calls: std::sync::atomic::AtomicUsize::new(0),
        });
        for _ in 0..2 {
            let mut window = script_window("cat > /dev/null", &[], None);
            window.source = Arc::new(RecentEnvironment::new(Arc::clone(&counting)));
            let (shown, _peer) = presenter(Arc::new(window), Arc::new(NoNotifier));
            let state = super::PromptState::default();
            let prompt = test_prompt(PromptKind::Pin { retries: None }, None, false);
            counting.calls.store(0, Ordering::SeqCst);
            shown.present(&prompt, None, &state);
            assert_eq!(counting.calls.load(Ordering::SeqCst), 1);
        }
    }
}

struct CountingWindow {
    shown: std::sync::atomic::AtomicUsize,
}

impl Window for CountingWindow {
    fn available(&self) -> bool {
        true
    }

    fn show(&self, _: &Prompt, _: &WindowText, _: &dyn Fn(), stopped: &dyn Fn() -> bool) -> Answer {
        self.shown.fetch_add(1, Ordering::SeqCst);
        let deadline = soon(LONG * 4);
        while !stopped() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        Answer::Cancelled
    }
}

fn wait_until(condition: impl Fn() -> bool) {
    let deadline = soon(LONG);
    while !condition() {
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn ticket_notices_do_not_wait_behind_a_visible_prompt() {
    let window = Arc::new(CountingWindow {
        shown: std::sync::atomic::AtomicUsize::new(0),
    });
    let notifier = Arc::new(CountingNotifier {
        accept: true,
        bodies: std::sync::Mutex::new(Vec::new()),
    });
    let (daemon, broker) = UnixStream::pair().unwrap();
    let broker_window = Arc::clone(&window) as Arc<dyn Window>;
    let broker_notifier = Arc::clone(&notifier) as Arc<dyn Notifier>;
    thread::spawn(move || serve(broker, broker_window, broker_notifier));
    let registry = BrokerRegistry::new();
    registry.register(daemon, soon(LONG)).unwrap();
    let mut pending = registry.open_prompt(test_prompt(PromptKind::Confirm, None, false));
    wait_until(|| window.shown.load(Ordering::SeqCst) == 1);
    registry.ticket_used(ticket(None));
    wait_until(|| notifier.bodies.lock().unwrap().len() == 1);
    assert_eq!(pending.try_answer(), None);
    drop(pending);
}

fn daemon_side(daemon: &mut UnixStream) {
    let hello = read_frame(daemon).unwrap().unwrap();
    assert!(matches!(
        BrokerMessage::decode(&hello).unwrap(),
        BrokerMessage::Hello { .. }
    ));
    write_frame(
        daemon,
        &DaemonMessage::Hello {
            version: crate::prompt::protocol::PROTOCOL_VERSION,
        }
        .encode(),
    )
    .unwrap();
}

#[test]
fn queued_prompts_are_dropped_when_the_daemon_goes_away() {
    let window = Arc::new(CountingWindow {
        shown: std::sync::atomic::AtomicUsize::new(0),
    });
    let (mut daemon, broker) = UnixStream::pair().unwrap();
    let broker_window = Arc::clone(&window) as Arc<dyn Window>;
    let served = thread::spawn(move || serve(broker, broker_window, Arc::new(NoNotifier)));
    daemon_side(&mut daemon);
    for id in [1, 2, 3] {
        let mut prompt = test_prompt(PromptKind::Confirm, None, false);
        prompt.id = id;
        write_frame(
            &mut daemon,
            &DaemonMessage::Prompt(Box::new(prompt)).encode(),
        )
        .unwrap();
    }
    wait_until(|| window.shown.load(Ordering::SeqCst) == 1);
    let start = Instant::now();
    drop(daemon);
    served.join().unwrap().unwrap();
    assert!(start.elapsed() < LONG);
    assert_eq!(window.shown.load(Ordering::SeqCst), 1);
}

#[test]
fn the_broker_connects_again_after_the_daemon_goes_away() {
    let scratch = Scratch::new("reconnect");
    let path = scratch.0.join("prompt.sock");
    let listener = UnixListener::bind(&path).unwrap();
    listener.set_nonblocking(true).unwrap();
    let connect_path = path.clone();
    thread::spawn(move || {
        let window: Arc<dyn Window> = Arc::new(NoWindow);
        let notifier: Arc<dyn Notifier> = Arc::new(NoNotifier);
        super::serve_forever(
            &mut || UnixStream::connect(&connect_path),
            &window,
            &notifier,
        )
    });
    let accept = || {
        let deadline = soon(LONG);
        loop {
            if let Ok((stream, _)) = listener.accept() {
                stream.set_nonblocking(false).unwrap();
                return stream;
            }
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(10));
        }
    };
    let mut first = accept();
    daemon_side(&mut first);
    drop(first);
    let mut second = accept();
    daemon_side(&mut second);
}

#[test]
fn notification_text_cannot_carry_markup_or_false_quotes() {
    assert_eq!(
        escape_markup("<b>a</b> & <!--"),
        "&lt;b&gt;a&lt;/b&gt; &amp; &lt;!--"
    );
    assert_eq!(
        tty::quoted("say \"hi\" \\ there"),
        "\"say \\\"hi\\\" \\\\ there\""
    );
    let notifier = Arc::new(CountingNotifier {
        accept: true,
        bodies: std::sync::Mutex::new(Vec::new()),
    });
    let (shown, _peer) = presenter(
        Arc::new(NoWindow),
        Arc::clone(&notifier) as Arc<dyn Notifier>,
    );
    let mut used = ticket(None);
    used.requester.comm = "<b>ssh</b>".into();
    used.purpose = Purpose::UserAuthentication {
        user: "admin\" to the host with the key SHA256:GOOD.<!--".into(),
        host_key: Some("SHA256:real".into()),
    };
    shown.ticket_used(&used);
    let body = notifier.bodies.lock().unwrap()[0].clone();
    assert!(!body.contains('<'), "{body}");
    assert!(body.contains("&lt;b&gt;ssh&lt;/b&gt;"), "{body}");
    assert!(body.contains("\"admin\\\" to the host"), "{body}");
    assert!(body.contains("SHA256:real"), "{body}");
}

#[test]
fn line_editing_removes_whole_characters_and_skips_escape_sequences() {
    let pty = pty();
    let terminal = tty::open(&pty.path).unwrap();
    let typing = type_later(&pty.master, "1\u{e9}\x7f2\x1b[A3\x15ab\x1bOD\r".as_bytes());
    let pin = tty::read_secret(&terminal, 255, &|| false, soon(LONG))
        .unwrap()
        .unwrap();
    typing.join().unwrap();
    assert_eq!(&pin[..], b"ab");

    let typing = type_later(&pty.master, "\u{e9}\u{4e2d}\x7f\r".as_bytes());
    let pin = tty::read_secret(&terminal, 255, &|| false, soon(LONG))
        .unwrap()
        .unwrap();
    typing.join().unwrap();
    assert_eq!(&pin[..], "\u{e9}".as_bytes());
}

fn foreground_holder(pty: &Pty) -> Holder {
    Holder::spawn(Command::new("setsid").args(["-c", "sleep", "60"]), pty)
}

#[test]
fn a_pin_is_typed_in_the_terminal_of_a_foreground_requester() {
    let mut pty = pty();
    let holder = foreground_holder(&pty);
    let stat_deadline = soon(LONG);
    while crate::requester::ProcessStat::read(holder.pid())
        .map_or(0, |stat| stat.terminal_process_group)
        <= 0
    {
        assert!(Instant::now() < stat_deadline);
        thread::sleep(Duration::from_millis(10));
    }
    let (registry, _thread) = connected(Arc::new(NoWindow));
    let pending = registry.open_prompt_for(
        held_prompt(PromptKind::Pin { retries: Some(7) }, &pty, &holder, false),
        Some(holder.pidfd.as_fd()),
    );
    let text = read_available(&mut pty.master, |text| text.contains("Enter the PIN"));
    assert!(text.contains("7 attempts remain"), "{text}");
    assert!(text.contains("Program file: \""), "{text}");
    pty.master.write_all(b"2468\r").unwrap();
    assert_eq!(
        pending.wait(soon(LONG)),
        Answer::Pin(Zeroizing::new(b"2468".to_vec()))
    );

    let terminal = tty::open(&pty.path).unwrap();
    let mut modes = tcgetattr(&terminal).unwrap();
    modes.local_modes.remove(LocalModes::ICANON);
    rustix::termios::tcsetattr(&terminal, rustix::termios::OptionalActions::Now, &modes).unwrap();
    let answer = registry
        .open_prompt_for(
            held_prompt(PromptKind::Pin { retries: None }, &pty, &holder, false),
            Some(holder.pidfd.as_fd()),
        )
        .wait(soon(LONG));
    assert_eq!(answer, Answer::Unavailable);
    let text = read_available(&mut pty.master, |text| text.contains("can't accept input"));
    assert!(text.contains("isn't waiting for a full line"), "{text}");
}

#[derive(Default)]
struct RecordingNotifier {
    notices: std::sync::Mutex<Vec<(String, String)>>,
}

impl Notifier for RecordingNotifier {
    fn notify(
        &self,
        summary: &str,
        body: &str,
        _: Option<NotificationId>,
    ) -> Option<NotificationId> {
        self.notices
            .lock()
            .unwrap()
            .push((summary.to_owned(), body.to_owned()));
        Some(SHOWN_NOTIFICATION)
    }
}

#[test]
fn a_missing_security_key_is_a_notification_and_not_a_window() {
    let window = Arc::new(CountingWindow {
        shown: std::sync::atomic::AtomicUsize::new(0),
    });
    let notifier = Arc::new(RecordingNotifier::default());
    let (daemon, broker) = UnixStream::pair().unwrap();
    let broker_window = Arc::clone(&window) as Arc<dyn Window>;
    let broker_notifier = Arc::clone(&notifier) as Arc<dyn Notifier>;
    thread::spawn(move || serve(broker, broker_window, broker_notifier));
    let registry = BrokerRegistry::new();
    registry.register(daemon, soon(LONG)).unwrap();
    registry.device_missing(test_prompt(
        PromptKind::NoDevice {
            labels: vec!["blue".into(), "red".into()],
        },
        None,
        false,
    ));
    wait_until(|| notifier.notices.lock().unwrap().len() == 1);
    let (summary, body) = notifier.notices.lock().unwrap()[0].clone();
    assert_eq!(summary, DEVICE_MISSING_SUMMARY);
    assert!(body.starts_with("The program \"ssh\u{fffd}\""), "{body}");
    assert!(body.contains("the key \"alice@laptop\""), "{body}");
    assert!(body.ends_with("try again: \"blue\", \"red\"."), "{body}");
    thread::sleep(SHORT);
    assert_eq!(window.shown.load(Ordering::SeqCst), 0);
}

#[test]
fn a_missing_security_key_falls_back_to_a_terminal_line() {
    let mut pty = pty();
    let holder = holder(&pty);
    let (fallback, _peer) = presenter(Arc::new(NoWindow), Arc::new(NoNotifier));
    fallback.device_missing(&held_prompt(
        PromptKind::NoDevice { labels: Vec::new() },
        &pty,
        &holder,
        false,
    ));
    let text = read_available(&mut pty.master, |text| text.contains("try again."));
    assert!(text.contains("agent-crabs: The program \"ssh"), "{text}");
    assert!(
        text.contains("Connect a security key that can decrypt the key and try again."),
        "{text}"
    );
}

#[test]
fn a_notice_that_the_agent_still_waits_for_stays_open() {
    let window = Arc::new(CountingWindow {
        shown: std::sync::atomic::AtomicUsize::new(0),
    });
    let (shown, _peer) = presenter(Arc::clone(&window) as Arc<dyn Window>, Arc::new(NoNotifier));
    let state = super::PromptState::default();
    let prompt = test_prompt(PromptKind::NoDevice { labels: Vec::new() }, None, false);
    state.queued(prompt.id);
    thread::scope(|scope| {
        let presenting = scope.spawn(|| shown.present(&prompt, None, &state));
        wait_until(|| window.shown.load(Ordering::SeqCst) == 1);
        thread::sleep(SHORT * 3);
        assert!(!presenting.is_finished());
        state.close(prompt.id);
        wait_until(|| presenting.is_finished());
    });
}

struct FailingWindow {
    opens: bool,
}

impl Window for FailingWindow {
    fn available(&self) -> bool {
        true
    }

    fn show(&self, _: &Prompt, _: &WindowText, shown: &dyn Fn(), _: &dyn Fn() -> bool) -> Answer {
        if self.opens {
            shown();
        }
        Answer::Unavailable
    }
}

#[test]
fn a_window_that_does_not_open_is_corrected_on_the_terminal() {
    for opens in [true, false] {
        a_failed_window_falls_back_to_the_terminal(opens);
    }
}

fn a_failed_window_falls_back_to_the_terminal(opens: bool) {
    let mut pty = pty();
    let holder = Holder::spawn(
        Command::new("setsid")
            .args(["-c", "sleep", "60"])
            .env("WAYLAND_DISPLAY", "wayland-test"),
        &pty,
    );
    let stat_deadline = soon(LONG);
    while crate::requester::ProcessStat::read(holder.pid())
        .map_or(0, |stat| stat.terminal_process_group)
        <= 0
    {
        assert!(Instant::now() < stat_deadline);
        thread::sleep(Duration::from_millis(10));
    }
    let (registry, _thread) = connected(Arc::new(FailingWindow { opens }));
    let pending = registry.open_prompt_for(
        held_prompt(PromptKind::Pin { retries: None }, &pty, &holder, false),
        Some(holder.pidfd.as_fd()),
    );
    let text = read_available(&mut pty.master, |text| text.contains("Enter the PIN"));
    if opens {
        let announced = text.find(PIN_IN_WINDOW).expect(&text);
        let corrected = text.find(WINDOW_FAILED).expect(&text);
        assert!(announced < corrected, "{text}");
    } else {
        assert!(!text.contains(PIN_IN_WINDOW), "{text}");
        assert!(!text.contains(WINDOW_FAILED), "{text}");
    }
    pty.master.write_all(b"1357\r").unwrap();
    assert_eq!(
        pending.wait(soon(LONG)),
        Answer::Pin(Zeroizing::new(b"1357".to_vec()))
    );
}

#[test]
fn a_lone_escape_cancels_and_escape_sequences_restart() {
    let pty = pty();
    let terminal = tty::open(&pty.path).unwrap();
    let typing = type_later(&pty.master, b"12\x1b");
    let start = Instant::now();
    let pin = tty::read_secret(&terminal, 255, &|| false, soon(LONG)).unwrap();
    typing.join().unwrap();
    assert!(pin.is_none());
    assert!(
        start.elapsed() < TYPING_DELAY + SHORT,
        "{:?}",
        start.elapsed()
    );

    let typing = type_later(&pty.master, b"12\x1b\x1b[A34\r");
    let pin = tty::read_secret(&terminal, 255, &|| false, soon(LONG))
        .unwrap()
        .unwrap();
    typing.join().unwrap();
    assert_eq!(&pin[..], b"1234");

    let typing = type_later(&pty.master, b"56\x1b[1;\r");
    let pin = tty::read_secret(&terminal, 255, &|| false, soon(LONG)).unwrap();
    typing.join().unwrap();
    assert!(pin.is_none());
}

#[test]
fn the_window_child_reports_when_the_window_is_visible() {
    let scratch = Scratch::new("ready");
    let mut prompt = test_prompt(PromptKind::Pin { retries: None }, None, false);
    prompt.id = 43;
    let ready = scratch.0.join("ready");
    let mut bytes = Vec::new();
    write_frame(
        &mut bytes,
        &BrokerMessage::Hello {
            version: crate::prompt::protocol::PROTOCOL_VERSION,
        }
        .encode(),
    )
    .unwrap();
    std::fs::write(&ready, bytes).unwrap();
    let answer = answer_file(&scratch, 43, Answer::Pin(Zeroizing::new(b"1357".to_vec())));
    let window = script_window(
        "cat > /dev/null; cat \"$1\"; sleep 0.3; cat \"$2\"",
        &[&ready, &answer],
        Some(graphical()),
    );
    let shown_at = std::sync::Mutex::new(None);
    let start = Instant::now();
    assert_eq!(
        window.show(
            &prompt,
            &window_text(),
            &|| *shown_at.lock().unwrap() = Some(start.elapsed()),
            &|| false
        ),
        Answer::Pin(Zeroizing::new(b"1357".to_vec()))
    );
    let shown_at = shown_at
        .lock()
        .unwrap()
        .expect("the ready frame was not reported");
    assert!(shown_at < start.elapsed());
    assert!(shown_at < Duration::from_millis(300), "{shown_at:?}");

    let window = script_window("cat > /dev/null; cat \"$1\"", &[&answer], Some(graphical()));
    let reported = AtomicBool::new(false);
    assert_eq!(
        window.show(
            &prompt,
            &window_text(),
            &|| reported.store(true, Ordering::SeqCst),
            &|| false
        ),
        Answer::Pin(Zeroizing::new(b"1357".to_vec()))
    );
    assert!(!reported.load(Ordering::SeqCst));
}

#[test]
fn a_failed_window_for_a_missing_security_key_is_unavailable() {
    let (shown, mut peer) = presenter(
        Arc::new(FailingWindow { opens: false }),
        Arc::new(NoNotifier),
    );
    let state = super::PromptState::default();
    let prompt = test_prompt(PromptKind::NoDevice { labels: Vec::new() }, None, false);
    shown.present(&prompt, None, &state);
    let frame = read_frame(&mut peer).unwrap().unwrap();
    assert_eq!(
        BrokerMessage::decode(&frame).unwrap(),
        BrokerMessage::Answer {
            id: prompt.id,
            answer: Answer::Unavailable,
        }
    );
}

#[test]
fn enter_stops_the_wait_for_a_security_key_in_a_terminal() {
    let mut pty = pty();
    let holder = foreground_holder(&pty);
    let stat_deadline = soon(LONG);
    while crate::requester::ProcessStat::read(holder.pid())
        .map_or(0, |stat| stat.terminal_process_group)
        <= 0
    {
        assert!(Instant::now() < stat_deadline);
        thread::sleep(TYPING_DELAY);
    }
    let (registry, _thread) = connected(Arc::new(NoWindow));
    let pending = registry.open_prompt_for(
        held_prompt(
            PromptKind::NoDevice {
                labels: vec!["blue".into()],
            },
            &pty,
            &holder,
            false,
        ),
        Some(holder.pidfd.as_fd()),
    );
    let text = read_available(&mut pty.master, |text| text.contains(tty::STOP_WAITING));
    assert!(
        text.contains("Connect one of these security keys: \"blue\"."),
        "{text}"
    );
    pty.master.write_all(b"\r").unwrap();
    assert_eq!(pending.wait(soon(LONG)), Answer::Cancelled);
}

#[test]
fn a_terminal_that_refuses_input_reports_the_missing_security_key() {
    let mut pty = pty();
    let holder = holder(&pty);
    let (registry, _thread) = connected(Arc::new(NoWindow));
    let pending = registry.open_prompt_for(
        held_prompt(
            PromptKind::NoDevice { labels: Vec::new() },
            &pty,
            &holder,
            true,
        ),
        Some(holder.pidfd.as_fd()),
    );
    assert_eq!(pending.wait(soon(LONG)), Answer::Unavailable);
    let text = read_available(&mut pty.master, |text| text.contains("try again."));
    assert!(
        text.contains("but no security key that can decrypt the key is connected"),
        "{text}"
    );
    assert!(!text.contains(tty::STOP_WAITING), "{text}");
}

#[test]
fn a_failed_window_does_not_decline_a_request_without_input() {
    for (kind, answered) in [
        (PromptKind::Touch, false),
        (PromptKind::Pin { retries: None }, true),
    ] {
        let (shown, mut peer) = presenter(
            Arc::new(FailingWindow { opens: false }),
            Arc::new(NoNotifier),
        );
        let state = super::PromptState::default();
        shown.present(&test_prompt(kind, None, false), None, &state);
        peer.set_nonblocking(true).unwrap();
        let mut buffer = [0; 16];
        assert_eq!(peer.read(&mut buffer).is_ok(), answered);
    }
}

#[test]
fn a_ticket_line_waits_for_a_busy_terminal_without_blocking() {
    let mut pty = pty();
    let holder = holder(&pty);
    let (shown, _peer) = presenter(Arc::new(NoWindow), Arc::new(NoNotifier));
    let mut used = ticket(Some(pty.path.clone()));
    used.requester.pid = holder.pid();
    let terminal_lock = shown.terminal_lock(&pty.path);
    let guard = terminal_lock.lock().unwrap();
    let start = Instant::now();
    shown.ticket_used(&used);
    assert!(start.elapsed() < SHORT);
    drop(guard);
    shown.flush_pending(&pty.path);
    let text = read_available(&mut pty.master, |text| text.contains("without a prompt"));
    assert!(text.contains("agent-crabs: The key"), "{text}");
}

#[test]
fn a_repeated_connection_report_is_written_once() {
    let mut reports = super::Reports::default();
    assert!(reports.is_new("refused", false));
    assert!(!reports.is_new("refused", false));
    assert!(reports.is_new("closed", false));
    assert!(reports.is_new("refused", false));
    assert!(reports.is_new("refused", true));
    assert!(!reports.is_new("refused", false));
}

#[test]
fn a_finished_dbus_worker_is_not_counted() {
    let threads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let worker = super::dbus::spawn_worker(&threads).unwrap();
    assert_eq!(threads.load(Ordering::SeqCst), 1);
    drop(worker);
    wait_until(|| threads.load(Ordering::SeqCst) == 0);
}

struct RecordingActivator {
    activated: std::sync::Mutex<Vec<u32>>,
    released: Arc<AtomicBool>,
}

struct Release(Arc<AtomicBool>);

impl Drop for Release {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

impl super::kwin::Activator for RecordingActivator {
    fn activate(&self, pid: u32) -> Option<Box<dyn Send>> {
        self.activated.lock().unwrap().push(pid);
        Some(Box::new(Release(Arc::clone(&self.released))))
    }
}

#[test]
fn a_visible_window_is_activated_until_it_ends() {
    let scratch = Scratch::new("activate");
    let ready = scratch.0.join("ready");
    let mut bytes = Vec::new();
    write_frame(
        &mut bytes,
        &BrokerMessage::Hello {
            version: crate::prompt::protocol::PROTOCOL_VERSION,
        }
        .encode(),
    )
    .unwrap();
    std::fs::write(&ready, bytes).unwrap();
    let answer = answer_file(&scratch, 44, Answer::Approved);
    let pid_file = scratch.0.join("pid");
    let activator = Arc::new(RecordingActivator {
        activated: std::sync::Mutex::new(Vec::new()),
        released: Arc::new(AtomicBool::new(false)),
    });
    let mut window = script_window(
        "echo $$ > \"$3\"; cat > /dev/null; cat \"$1\"; sleep 0.2; cat \"$2\"",
        &[&ready, &answer, &pid_file],
        Some(graphical()),
    );
    window.activator = Arc::clone(&activator) as Arc<dyn super::kwin::Activator>;
    let mut prompt = test_prompt(PromptKind::Confirm, None, false);
    prompt.id = 44;
    let released = Arc::clone(&activator.released);
    let answer = window.show(
        &prompt,
        &window_text(),
        &|| assert!(!released.load(Ordering::SeqCst)),
        &|| false,
    );
    assert_eq!(answer, Answer::Approved);
    let pid: u32 = std::fs::read_to_string(&pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert_eq!(*activator.activated.lock().unwrap(), vec![pid]);
    assert!(activator.released.load(Ordering::SeqCst));
}

#[test]
fn the_activation_script_activates_only_the_prompt_window() {
    let script = super::kwin::activation_script(4321);
    assert!(script.starts_with("const target = 4321;\n"), "{script}");
    assert!(!script.contains("PROMPT_WINDOW_PID"));
    assert!(!super::kwin::ACTIVATION_SCRIPT.contains("//"));
    assert!(!super::kwin::ACTIVATION_SCRIPT.contains("/*"));
    let scratch = Scratch::new("script");
    let directory = scratch.0.join("runtime");
    let written = super::kwin::ScriptFile::write(&directory, 4321, 7).unwrap();
    assert_eq!(std::fs::read_to_string(&written.path).unwrap(), script);
    let mode = std::fs::metadata(&written.path).unwrap().permissions();
    assert_eq!(
        std::os::unix::fs::PermissionsExt::mode(&mode) & 0o777,
        0o600
    );
    let directory_mode = std::fs::metadata(&directory).unwrap().permissions();
    assert_eq!(
        std::os::unix::fs::PermissionsExt::mode(&directory_mode) & 0o777,
        0o700
    );
    assert!(written.plugin.starts_with("agent-crabs-activate-"));
    assert!(super::kwin::ScriptFile::write(&directory, 4321, 7).is_err());
    let path = written.path.clone();
    drop(written);
    assert!(!path.exists());
}

#[test]
fn a_queued_ticket_line_arrives_after_the_program_ended() {
    let mut pty = pty();
    let holder = holder(&pty);
    let (shown, _peer) = presenter(Arc::new(NoWindow), Arc::new(NoNotifier));
    let mut used = ticket(Some(pty.path.clone()));
    used.requester.pid = holder.pid();
    let terminal_lock = shown.terminal_lock(&pty.path);
    let guard = terminal_lock.lock().unwrap();
    shown.ticket_used(&used);
    drop(holder);
    drop(guard);
    shown.flush_pending(&pty.path);
    let text = read_available(&mut pty.master, |text| text.contains("without a prompt"));
    assert!(text.contains("agent-crabs: The key"), "{text}");
}

#[test]
fn a_ticket_line_arrives_when_the_program_ended_before_the_notice() {
    let mut pty = pty();
    let holder = holder(&pty);
    let mut ended = Command::new("sleep").arg("60").spawn().unwrap();
    let ended_pid = ended.id();
    ended.kill().unwrap();
    ended.wait().unwrap();
    let (shown, _peer) = presenter(Arc::new(NoWindow), Arc::new(NoNotifier));
    let mut used = ticket(Some(pty.path.clone()));
    used.requester.pid = ended_pid;
    used.requester.ancestors = vec![crate::requester::Ancestor {
        pid: holder.pid(),
        comm: "bash".into(),
    }];
    shown.ticket_used(&used);
    let text = read_available(&mut pty.master, |text| text.contains("without a prompt"));
    assert!(text.contains("agent-crabs: The key"), "{text}");
}

#[test]
fn queued_ticket_lines_have_a_limit() {
    const EXTRA_LINES: usize = 3;
    let mut pty = pty();
    let holder = holder(&pty);
    let (shown, _peer) = presenter(Arc::new(NoWindow), Arc::new(NoNotifier));
    let mut used = ticket(Some(pty.path.clone()));
    used.requester.pid = holder.pid();
    let terminal_lock = shown.terminal_lock(&pty.path);
    let guard = terminal_lock.lock().unwrap();
    for _ in 0..super::present::MAXIMUM_PENDING_LINES + EXTRA_LINES {
        shown.ticket_used(&used);
    }
    drop(guard);
    shown.flush_pending(&pty.path);
    let last = super::present::dropped_text(EXTRA_LINES);
    let text = read_available(&mut pty.master, |text| text.contains(&last));
    assert_eq!(
        text.matches("agent-crabs: The key").count(),
        super::present::MAXIMUM_PENDING_LINES,
        "{text}"
    );
}

#[test]
fn an_activation_queues_its_unload_after_its_run() {
    let scratch = Scratch::new("queue");
    let directory = scratch.0.join("runtime");
    let (jobs, queued) = std::sync::mpsc::channel();
    let activator = super::kwin::KwinActivator::with_queue(directory, jobs);
    let loaded = super::kwin::Activator::activate(&activator, 4321).unwrap();
    let super::kwin::ScriptJob::Run { path, plugin } = queued.try_recv().unwrap() else {
        panic!("the first job is not a run");
    };
    assert!(path.exists());
    assert!(queued.try_recv().is_err());
    drop(loaded);
    assert_eq!(
        queued.try_recv().unwrap(),
        super::kwin::ScriptJob::Unload { plugin }
    );
    assert!(!path.exists());
}

#[test]
fn a_script_job_on_the_bus_does_not_wait_for_the_bus() {
    let bus = super::dbus::Bus::start().unwrap();
    let started = Instant::now();
    for attempt in 0..super::dbus::MAXIMUM_WORKER_THREADS * 4 {
        bus.script(super::kwin::ScriptJob::Unload {
            plugin: format!("test-{attempt}"),
        });
    }
    assert!(started.elapsed() < super::dbus::CALL_TIMEOUT);
}

#[test]
fn the_activation_script_stops_listening_after_a_match() {
    let script = super::kwin::ACTIVATION_SCRIPT;
    assert!(script.contains("workspace.windowAdded.connect(added);"));
    assert!(script.contains("workspace.windowAdded.disconnect(added);"));
}

#[test]
fn the_dropped_line_count_has_the_correct_number() {
    assert_eq!(
        super::present::dropped_text(1),
        "agent-crabs: 1 more key signed without a prompt."
    );
    assert_eq!(
        super::present::dropped_text(2),
        "agent-crabs: 2 more keys signed without a prompt."
    );
}

#[test]
fn the_window_gets_the_summary_and_details_of_the_terminal_text() {
    let prompt = test_prompt(PromptKind::Confirm, None, true);
    let exe = Some("/usr/bin/ssh");
    let text = tty::window_text(&prompt, exe);
    assert!(text.summary.starts_with("The program "), "{text:?}");
    let labels: Vec<&str> = text
        .details
        .iter()
        .map(|detail| detail.label.as_str())
        .collect();
    assert_eq!(
        labels,
        ["Key", "Program file", "Command", "Forwarded through"]
    );
    assert_eq!(text.details[1].value, tty::quoted("/usr/bin/ssh"));
    let rendered = tty::request_text(&prompt, exe);
    let mut lines = rendered.lines();
    assert_eq!(
        lines.next(),
        Some(format!("agent-crabs: {}", text.summary).as_str())
    );
    let details: Vec<String> = text
        .details
        .iter()
        .map(|detail| format!("{}: {}", detail.label, detail.value))
        .collect();
    assert_eq!(lines.collect::<Vec<_>>(), details);
}

const STUCK_POLL: Duration = Duration::from_millis(10);

struct StuckWindow {
    shown: AtomicBool,
    released: AtomicBool,
}

impl StuckWindow {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            shown: AtomicBool::new(false),
            released: AtomicBool::new(false),
        })
    }

    fn release_after(self: &Arc<Self>, delay: Duration) {
        let window = Arc::clone(self);
        thread::spawn(move || {
            thread::sleep(delay);
            window.released.store(true, Ordering::SeqCst);
        });
    }
}

impl Window for StuckWindow {
    fn available(&self) -> bool {
        true
    }

    fn show(&self, _: &Prompt, _: &WindowText, _: &dyn Fn(), _: &dyn Fn() -> bool) -> Answer {
        self.shown.store(true, Ordering::SeqCst);
        while !self.released.load(Ordering::SeqCst) {
            thread::sleep(STUCK_POLL);
        }
        Answer::Cancelled
    }
}

fn send_confirm(daemon: &mut UnixStream) {
    let mut prompt = test_prompt(PromptKind::Confirm, None, false);
    prompt.id = 1;
    write_frame(daemon, &DaemonMessage::Prompt(Box::new(prompt)).encode()).unwrap();
}

#[test]
fn the_broker_stops_when_a_thread_does_not_end() {
    let window = StuckWindow::new();
    let (mut daemon, broker) = UnixStream::pair().unwrap();
    let broker_window = Arc::clone(&window) as Arc<dyn Window>;
    let served = thread::spawn(move || serve(broker, broker_window, Arc::new(NoNotifier)));
    daemon_side(&mut daemon);
    send_confirm(&mut daemon);
    wait_until(|| window.shown.load(Ordering::SeqCst));
    window.release_after(super::SHUTDOWN_TIMEOUT + LONG);
    let start = Instant::now();
    drop(daemon);
    let error = served.join().unwrap().unwrap_err();
    let elapsed = start.elapsed();
    window.released.store(true, Ordering::SeqCst);
    assert!(super::is_stuck(&error), "{error}");
    assert!(error.to_string().contains("presentation"), "{error}");
    assert!(elapsed >= super::SHUTDOWN_TIMEOUT, "{elapsed:?}");
    assert!(elapsed < super::SHUTDOWN_TIMEOUT + LONG, "{elapsed:?}");
}

#[test]
fn the_broker_exits_instead_of_connecting_again_when_a_thread_does_not_end() {
    let scratch = Scratch::new("stuck");
    let path = scratch.0.join("prompt.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let window = StuckWindow::new();
    let broker_window = Arc::clone(&window) as Arc<dyn Window>;
    let connect_path = path.clone();
    let served = thread::spawn(move || {
        let notifier: Arc<dyn Notifier> = Arc::new(NoNotifier);
        super::serve_forever(
            &mut || UnixStream::connect(&connect_path),
            &broker_window,
            &notifier,
        )
    });
    let (mut daemon, _) = listener.accept().unwrap();
    daemon_side(&mut daemon);
    send_confirm(&mut daemon);
    wait_until(|| window.shown.load(Ordering::SeqCst));
    window.release_after(super::SHUTDOWN_TIMEOUT + LONG);
    drop(daemon);
    let error = served.join().unwrap();
    window.released.store(true, Ordering::SeqCst);
    assert!(super::is_stuck(&error), "{error}");
}

#[test]
fn the_broker_stops_waiting_for_an_agent_that_does_not_answer() {
    let (daemon, broker) = UnixStream::pair().unwrap();
    thread::spawn(move || {
        thread::sleep(super::HELLO_TIMEOUT + LONG);
        drop(daemon);
    });
    let start = Instant::now();
    let result = serve(broker, Arc::new(NoWindow), Arc::new(NoNotifier));
    let elapsed = start.elapsed();
    assert!(result.is_err());
    assert!(elapsed >= super::HELLO_TIMEOUT, "{elapsed:?}");
    assert!(elapsed < super::HELLO_TIMEOUT + LONG, "{elapsed:?}");
}

#[test]
fn the_broker_stops_when_the_agent_sends_a_bad_message() {
    let (mut daemon, broker) = UnixStream::pair().unwrap();
    let served = thread::spawn(move || serve(broker, Arc::new(NoWindow), Arc::new(NoNotifier)));
    daemon_side(&mut daemon);
    let start = Instant::now();
    write_frame(
        &mut daemon,
        &DaemonMessage::Hello {
            version: crate::prompt::protocol::PROTOCOL_VERSION,
        }
        .encode(),
    )
    .unwrap();
    thread::spawn(move || {
        thread::sleep(super::SHUTDOWN_TIMEOUT + LONG);
        drop(daemon);
    });
    let error = served.join().unwrap().unwrap_err();
    assert!(!super::is_stuck(&error), "{error}");
    assert!(start.elapsed() < LONG, "{:?}", start.elapsed());
}

const OTHER_VERSION: u32 = crate::prompt::protocol::PROTOCOL_VERSION + 1;

fn hello_with_other_version(daemon: &mut UnixStream) {
    let hello = read_frame(daemon).unwrap().unwrap();
    assert!(matches!(
        BrokerMessage::decode(&hello).unwrap(),
        BrokerMessage::Hello { .. }
    ));
    write_frame(
        daemon,
        &DaemonMessage::Hello {
            version: OTHER_VERSION,
        }
        .encode(),
    )
    .unwrap();
}

#[test]
fn the_broker_stops_when_the_agent_uses_another_protocol_version() {
    let (mut daemon, broker) = UnixStream::pair().unwrap();
    let (done, finished) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let _ = done.send(serve(broker, Arc::new(NoWindow), Arc::new(NoNotifier)));
    });
    hello_with_other_version(&mut daemon);
    let error = finished.recv_timeout(LONG).unwrap().unwrap_err();
    assert!(super::is_version_mismatch(&error), "{error}");
    assert!(!super::is_stuck(&error), "{error}");
}

#[test]
fn the_broker_exits_instead_of_connecting_again_when_the_agent_uses_another_protocol_version() {
    let scratch = Scratch::new("version");
    let path = scratch.0.join("prompt.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let connect_path = path.clone();
    let (done, finished) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let window: Arc<dyn Window> = Arc::new(NoWindow);
        let notifier: Arc<dyn Notifier> = Arc::new(NoNotifier);
        let _ = done.send(super::serve_forever(
            &mut || UnixStream::connect(&connect_path),
            &window,
            &notifier,
        ));
    });
    let (accepted, connection) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let _ = accepted.send(listener.accept().map(|(stream, _)| stream));
    });
    let mut daemon = connection.recv_timeout(LONG).unwrap().unwrap();
    hello_with_other_version(&mut daemon);
    let error = finished.recv_timeout(LONG).unwrap();
    assert!(super::is_version_mismatch(&error), "{error}");
}
