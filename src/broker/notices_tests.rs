use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use super::notices::{
    Coalescer, MAXIMUM_GROUP_AGE, MAXIMUM_GROUPS, Notice, NotificationId, QUIET_PERIOD,
    UPDATE_INTERVAL,
};
use super::present::{NoWindow, Notifier, TICKET_SUMMARY, notice_text, ticket_text};
use super::serve;
use crate::prompt::frame::{read_frame, write_frame};
use crate::prompt::protocol::{
    BrokerMessage, DaemonMessage, KeyDescription, PROTOCOL_VERSION, Prompt, PromptKind, Purpose,
    TicketUse,
};
use crate::requester::Requester;

const FIRST_ID: NotificationId = 41;
const BURST_LENGTH: u32 = 130;
const BURST_SPACING: Duration = Duration::from_millis(900);
const TERMINAL: &str = "/dev/pts/3";

#[derive(Debug, Clone, PartialEq, Eq)]
struct Shown {
    program: String,
    count: u32,
    replaces: Option<NotificationId>,
}

#[derive(Default)]
struct Screen {
    shown: Vec<Shown>,
    issued: NotificationId,
    refuse: bool,
}

impl Screen {
    fn show(
        &mut self,
        notice: &Notice,
        count: u32,
        replaces: Option<NotificationId>,
    ) -> Option<NotificationId> {
        let program = match notice {
            Notice::TicketUsed(ticket) => ticket.requester.comm.clone(),
            Notice::DeviceMissing(prompt) | Notice::Queued(prompt) => prompt.requester.comm.clone(),
        };
        self.shown.push(Shown {
            program,
            count,
            replaces,
        });
        if self.refuse {
            return None;
        }
        Some(replaces.unwrap_or_else(|| {
            let id = FIRST_ID + self.issued;
            self.issued += 1;
            id
        }))
    }

    fn summary(&self) -> Vec<(String, u32, Option<NotificationId>)> {
        self.shown
            .iter()
            .map(|shown| (shown.program.clone(), shown.count, shown.replaces))
            .collect()
    }
}

fn requester(program: &str, pid: u32) -> Requester {
    Requester {
        pid,
        uid: 1000,
        comm: program.into(),
        argv: vec![program.into()],
        arguments_truncated: false,
        ancestors: Vec::new(),
        tty: Some(TERMINAL.into()),
    }
}

fn key() -> KeyDescription {
    KeyDescription {
        comment: "alice@laptop".into(),
        fingerprint: "SHA256:abc".into(),
        algorithm: "ssh-mldsa44-ed25519".into(),
    }
}

fn ticket(program: &str, pid: u32, namespace: &str) -> TicketUse {
    TicketUse {
        key: key(),
        requester: requester(program, pid),
        purpose: Purpose::Signature {
            namespace: namespace.into(),
        },
    }
}

fn used(program: &str, pid: u32, namespace: &str) -> Notice {
    Notice::TicketUsed(Box::new(ticket(program, pid, namespace)))
}

fn missing(program: &str, pid: u32) -> Notice {
    Notice::DeviceMissing(Box::new(Prompt {
        id: 0,
        kind: PromptKind::NoDevice {
            labels: vec!["blue".into()],
        },
        key: key(),
        requester: requester(program, pid),
        purpose: Purpose::Signature {
            namespace: "git".into(),
        },
        forwarded_via: Vec::new(),
    }))
}

fn receive(coalescer: &mut Coalescer, screen: &mut Screen, notice: Notice, now: Instant) {
    coalescer.receive(notice, now, &mut |notice: &Notice, count, replaces| {
        screen.show(notice, count, replaces)
    });
}

fn tick(coalescer: &mut Coalescer, screen: &mut Screen, now: Instant) {
    coalescer.tick(now, &mut |notice: &Notice, count, replaces| {
        screen.show(notice, count, replaces)
    });
}

#[test]
fn the_first_notice_is_shown_at_once() {
    let mut coalescer = Coalescer::default();
    let mut screen = Screen::default();
    let start = Instant::now();
    receive(
        &mut coalescer,
        &mut screen,
        used("ssh-keygen", 10, "git"),
        start,
    );
    assert_eq!(screen.summary(), [("ssh-keygen".into(), 1, None)]);
    assert_eq!(coalescer.next_deadline(), Some(start + QUIET_PERIOD));
}

#[test]
fn a_burst_updates_one_notification_a_few_times() {
    let mut coalescer = Coalescer::default();
    let mut screen = Screen::default();
    let start = Instant::now();
    let mut now = start;
    for pid in 0..BURST_LENGTH {
        now = start + BURST_SPACING * pid;
        tick(&mut coalescer, &mut screen, now);
        receive(
            &mut coalescer,
            &mut screen,
            used("ssh-keygen", pid, "git"),
            now,
        );
    }
    let trailing = coalescer.next_deadline().unwrap();
    assert!(trailing <= now + UPDATE_INTERVAL);
    tick(&mut coalescer, &mut screen, trailing);

    let burst = BURST_SPACING * (BURST_LENGTH - 1);
    let most_updates = burst.as_secs() / UPDATE_INTERVAL.as_secs() + 2;
    assert!(
        screen.shown.len() as u64 <= most_updates,
        "{} notifications for a burst of {burst:?}",
        screen.shown.len()
    );
    assert_eq!(screen.shown[0].replaces, None);
    assert!(
        screen.shown[1..]
            .iter()
            .all(|shown| shown.replaces == Some(FIRST_ID))
    );
    assert_eq!(screen.shown.last().unwrap().count, BURST_LENGTH);
    assert!(
        screen
            .shown
            .windows(2)
            .all(|pair| pair[0].count < pair[1].count)
    );
}

#[test]
fn a_late_notice_is_shown_when_the_interval_ends() {
    let mut coalescer = Coalescer::default();
    let mut screen = Screen::default();
    let start = Instant::now();
    receive(
        &mut coalescer,
        &mut screen,
        used("ssh-keygen", 1, "git"),
        start,
    );
    let second = start + Duration::from_secs(1);
    receive(
        &mut coalescer,
        &mut screen,
        used("ssh-keygen", 2, "git"),
        second,
    );
    assert_eq!(screen.shown.len(), 1);
    assert_eq!(coalescer.next_deadline(), Some(start + UPDATE_INTERVAL));
    tick(&mut coalescer, &mut screen, start + UPDATE_INTERVAL);
    assert_eq!(
        screen.summary()[1],
        ("ssh-keygen".into(), 2, Some(FIRST_ID))
    );
    assert_eq!(coalescer.next_deadline(), Some(second + QUIET_PERIOD));
}

#[test]
fn notices_that_differ_get_their_own_notification() {
    let mut coalescer = Coalescer::default();
    let mut screen = Screen::default();
    let start = Instant::now();
    let mut other_terminal = ticket("ssh-keygen", 5, "git");
    other_terminal.requester.tty = Some("/dev/pts/4".into());
    let mut other_user = ticket("ssh-keygen", 6, "git");
    other_user.requester.uid = 1001;
    let mut other_key = ticket("ssh-keygen", 7, "git");
    other_key.key.fingerprint = "SHA256:def".into();
    let notices = [
        used("ssh-keygen", 1, "git"),
        used("curl", 2, "git"),
        used("ssh-keygen", 3, "file"),
        Notice::TicketUsed(Box::new(other_terminal)),
        Notice::TicketUsed(Box::new(other_user)),
        Notice::TicketUsed(Box::new(other_key)),
        missing("ssh-keygen", 8),
        used("ssh-keygen", 9, "git"),
    ];
    let distinct = notices.len() - 1;
    for notice in notices {
        receive(&mut coalescer, &mut screen, notice, start);
    }
    assert_eq!(screen.shown.len(), distinct, "{:?}", screen.summary());
    assert!(screen.shown.iter().all(|shown| shown.replaces.is_none()));
    assert!(screen.shown.iter().all(|shown| shown.count == 1));
}

#[test]
fn a_notice_after_a_quiet_period_starts_a_new_notification() {
    let mut coalescer = Coalescer::default();
    let mut screen = Screen::default();
    let start = Instant::now();
    receive(
        &mut coalescer,
        &mut screen,
        used("ssh-keygen", 1, "git"),
        start,
    );
    let quiet = start + QUIET_PERIOD;
    tick(&mut coalescer, &mut screen, quiet);
    assert_eq!(coalescer.next_deadline(), None);
    receive(
        &mut coalescer,
        &mut screen,
        used("ssh-keygen", 2, "git"),
        quiet,
    );
    assert_eq!(screen.summary()[1], ("ssh-keygen".into(), 1, None));
}

#[test]
fn a_long_stream_starts_a_new_notification_after_the_maximum_age() {
    let mut coalescer = Coalescer::default();
    let mut screen = Screen::default();
    let start = Instant::now();
    let spacing = QUIET_PERIOD / 2;
    let mut now = start;
    let mut pid = 0;
    while now < start + MAXIMUM_GROUP_AGE {
        receive(
            &mut coalescer,
            &mut screen,
            used("ssh-keygen", pid, "git"),
            now,
        );
        tick(&mut coalescer, &mut screen, now + UPDATE_INTERVAL);
        pid += 1;
        now += spacing;
    }
    let shown_just_before = start + MAXIMUM_GROUP_AGE.saturating_sub(Duration::from_secs(9));
    let waiting = start + MAXIMUM_GROUP_AGE.saturating_sub(Duration::from_secs(5));
    assert_eq!(now, start + MAXIMUM_GROUP_AGE);
    for at in [shown_just_before, waiting] {
        receive(
            &mut coalescer,
            &mut screen,
            used("ssh-keygen", pid, "git"),
            at,
        );
        pid += 1;
    }
    let shown_before_the_end = screen.shown.len();
    receive(
        &mut coalescer,
        &mut screen,
        used("ssh-keygen", pid, "git"),
        now,
    );
    assert_eq!(screen.shown.len(), shown_before_the_end + 2);
    let last = screen.shown.last().unwrap().clone();
    assert_eq!(last.count, 1);
    assert_eq!(last.replaces, None);
    let before = &screen.shown[screen.shown.len() - 2];
    assert_eq!(before.count, pid);
    assert_eq!(before.replaces, Some(FIRST_ID));
}

#[test]
fn the_oldest_group_ends_when_too_many_are_open() {
    let mut coalescer = Coalescer::default();
    let mut screen = Screen::default();
    let start = Instant::now();
    let programs: Vec<String> = (0..=MAXIMUM_GROUPS)
        .map(|index| format!("p{index}"))
        .collect();
    receive(
        &mut coalescer,
        &mut screen,
        used(&programs[0], 0, "git"),
        start,
    );
    receive(
        &mut coalescer,
        &mut screen,
        used(&programs[0], 1, "git"),
        start,
    );
    for (index, program) in programs.iter().enumerate().skip(1) {
        let now = start + Duration::from_millis(index as u64);
        receive(&mut coalescer, &mut screen, used(program, 2, "git"), now);
    }
    let first_group: Vec<_> = screen
        .summary()
        .into_iter()
        .filter(|(program, ..)| program == &programs[0])
        .collect();
    assert_eq!(
        first_group,
        [
            (programs[0].clone(), 1, None),
            (programs[0].clone(), 2, Some(FIRST_ID)),
        ]
    );
    let after = start + Duration::from_secs(1);
    receive(
        &mut coalescer,
        &mut screen,
        used(&programs[0], 3, "git"),
        after,
    );
    assert_eq!(screen.shown.last().unwrap().replaces, None);
}

#[test]
fn updates_of_a_failed_notification_are_new_notices_with_the_count() {
    let mut coalescer = Coalescer::default();
    let mut screen = Screen {
        refuse: true,
        ..Screen::default()
    };
    let start = Instant::now();
    receive(
        &mut coalescer,
        &mut screen,
        used("ssh-keygen", 1, "git"),
        start,
    );
    receive(
        &mut coalescer,
        &mut screen,
        used("ssh-keygen", 2, "git"),
        start,
    );
    tick(&mut coalescer, &mut screen, start + UPDATE_INTERVAL);
    assert_eq!(screen.summary()[1], ("ssh-keygen".into(), 2, None));
}

#[test]
fn repeated_notices_name_the_count_and_the_last_process() {
    let single = ticket("ssh-keygen", 4711, "git");
    assert_eq!(
        notice_text(&Notice::TicketUsed(Box::new(single.clone())), 1),
        ticket_text(&single)
    );
    let text = notice_text(&used("ssh-keygen", 4711, "git"), BURST_LENGTH);
    assert!(
        text.contains(&format!("signed {BURST_LENGTH} times without a prompt")),
        "{text}"
    );
    assert!(
        text.contains("The program was \"ssh-keygen\" (last process 4711)."),
        "{text}"
    );
    let text = notice_text(&missing("ssh-keygen", 4712), 3);
    assert!(
        text.contains(
            "The program \"ssh-keygen\" (last process 4712) asked 3 times to use the key"
        ),
        "{text}"
    );
    assert!(text.ends_with("try again: \"blue\"."), "{text}");
}

#[test]
fn a_queued_request_says_that_it_waits_for_an_earlier_one() {
    let Notice::DeviceMissing(prompt) = missing("ssh", 4713) else {
        unreachable!();
    };
    let queued = Notice::Queued(Box::new(Prompt {
        kind: PromptKind::Touch,
        ..*prompt
    }));
    let text = notice_text(&queued, 1);
    assert!(
        text.starts_with("The program \"ssh\" (process 4713) asked to use the key"),
        "{text}"
    );
    assert!(
        text.ends_with("The request waits until an earlier security key request ends."),
        "{text}"
    );
    let text = notice_text(&queued, 2);
    assert!(
        text.contains("(last process 4713) asked 2 times to use the key"),
        "{text}"
    );
    assert!(
        text.ends_with("The requests wait until an earlier security key request ends."),
        "{text}"
    );
}

#[derive(Default)]
struct RecordingNotifier {
    shown: Mutex<Vec<(String, Option<NotificationId>)>>,
}

impl Notifier for RecordingNotifier {
    fn notify(
        &self,
        summary: &str,
        body: &str,
        replaces: Option<NotificationId>,
    ) -> Option<NotificationId> {
        assert_eq!(summary, TICKET_SUMMARY);
        self.shown.lock().unwrap().push((body.to_owned(), replaces));
        Some(FIRST_ID)
    }
}

#[test]
fn the_prompt_service_shows_a_burst_as_one_notification() {
    let notifier = Arc::new(RecordingNotifier::default());
    let (mut daemon, broker) = UnixStream::pair().unwrap();
    let broker_notifier = Arc::clone(&notifier) as Arc<dyn Notifier>;
    let served = thread::spawn(move || serve(broker, Arc::new(NoWindow), broker_notifier));
    let hello = read_frame(&mut daemon).unwrap().unwrap();
    assert!(matches!(
        BrokerMessage::decode(&hello).unwrap(),
        BrokerMessage::Hello { .. }
    ));
    let greeting = DaemonMessage::Hello {
        version: PROTOCOL_VERSION,
    };
    write_frame(&mut daemon, &greeting.encode()).unwrap();
    for pid in 0..BURST_LENGTH {
        let notice = DaemonMessage::TicketUsed(Box::new(ticket("ssh-keygen", pid, "git")));
        write_frame(&mut daemon, &notice.encode()).unwrap();
    }
    drop(daemon);
    served.join().unwrap().unwrap();
    let shown = notifier.shown.lock().unwrap().clone();
    assert!(shown.len() >= 2, "{shown:?}");
    assert_eq!(shown[0].1, None);
    assert!(!shown[0].0.contains("times"), "{}", shown[0].0);
    assert!(
        shown[1..]
            .iter()
            .all(|(_, replaces)| *replaces == Some(FIRST_ID))
    );
    let last = &shown.last().unwrap().0;
    assert!(
        last.contains(&format!("signed {BURST_LENGTH} times")),
        "{last}"
    );
}
