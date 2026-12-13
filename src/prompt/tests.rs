use std::fs::File;
use std::io::Write as _;
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::wire::Writer as _;

use super::frame::{self, MAXIMUM_FRAME_LENGTH, read_frame, write_frame};
use super::protocol::{
    Answer, BrokerMessage, DaemonMessage, Description, Detail, KeyDescription,
    MAXIMUM_DETAIL_LENGTH, MAXIMUM_DETAILS, MAXIMUM_LABEL_LENGTH, MAXIMUM_LIST_LENGTH,
    MAXIMUM_LIST_TEXT_LENGTH, MAXIMUM_PIN_LENGTH, MAXIMUM_SUMMARY_LENGTH, MAXIMUM_TEXT_LENGTH,
    MAXIMUM_WINDOW_TEXT_LENGTH, PROTOCOL_VERSION, Prompt, PromptKind, Purpose, TRUNCATION_MARK,
    TicketUse, WindowRequest, WindowText,
};
use super::registry::{
    BrokerRegistry, DESCRIBE_TIMEOUT, PendingPrompt, QUEUE_LENGTH, RegisterError,
};
use super::scripted::{Received, Responder, ScriptedBroker};
use crate::requester::{Ancestor, Requester};

const LONG: Duration = Duration::from_secs(5);
const SHORT: Duration = Duration::from_millis(300);
const SLACK: Duration = Duration::from_millis(150);
const PIN: &[u8] = b"123456";
const PROMPT_MESSAGE_TAG: u8 = 2;
const NOTICE_KIND_TAG: u8 = 4;
const NO_DEVICE_KIND_TAG: u8 = 3;
const CONFIRM_KIND_TAG: u8 = 5;

fn soon(duration: Duration) -> Instant {
    Instant::now() + duration
}

fn requester() -> Requester {
    Requester {
        pid: 4242,
        uid: 1000,
        comm: "ssh".into(),
        argv: vec!["ssh".into(), "host.example".into()],
        arguments_truncated: false,
        ancestors: vec![Ancestor {
            pid: 4000,
            comm: "bash".into(),
        }],
        tty: Some("/dev/pts/3".into()),
    }
}

fn key() -> KeyDescription {
    KeyDescription {
        comment: "alice@laptop".into(),
        fingerprint: "SHA256:abc".into(),
        algorithm: "ssh-mldsa44-ed25519".into(),
    }
}

fn prompt(kind: PromptKind) -> Prompt {
    Prompt {
        id: 0,
        kind,
        key: key(),
        requester: requester(),
        purpose: Purpose::UserAuthentication {
            user: "alice".into(),
            host_key: Some("SHA256:host".into()),
        },
        forwarded_via: vec!["jump.example".into()],
    }
}

fn daemon_messages() -> Vec<DaemonMessage> {
    vec![
        DaemonMessage::Hello {
            version: PROTOCOL_VERSION,
        },
        DaemonMessage::Prompt(Box::new(prompt(PromptKind::Touch))),
        DaemonMessage::Prompt(Box::new(prompt(PromptKind::Select))),
        DaemonMessage::Prompt(Box::new(prompt(PromptKind::Pin { retries: Some(7) }))),
        DaemonMessage::Prompt(Box::new(prompt(PromptKind::Pin { retries: None }))),
        DaemonMessage::Prompt(Box::new(prompt(PromptKind::NoDevice {
            labels: vec!["YubiKey".into(), "Backup".into()],
        }))),
        DaemonMessage::Prompt(Box::new(Prompt {
            purpose: Purpose::Signature {
                namespace: "git".into(),
            },
            requester: Requester::default(),
            ..prompt(PromptKind::Notice {
                text: "notice".into(),
            })
        })),
        DaemonMessage::Close { id: 9 },
        DaemonMessage::DeviceMissing(Box::new(prompt(PromptKind::NoDevice {
            labels: vec!["YubiKey".into()],
        }))),
        DaemonMessage::Describe { id: 10 },
        DaemonMessage::TicketUsed(Box::new(TicketUse {
            key: key(),
            requester: requester(),
            purpose: Purpose::Management {
                operation: "forget".into(),
            },
        })),
        DaemonMessage::TicketUsed(Box::new(TicketUse {
            key: key(),
            requester: requester(),
            purpose: Purpose::Unknown,
        })),
    ]
}

fn broker_messages() -> Vec<BrokerMessage> {
    vec![
        BrokerMessage::Hello {
            version: PROTOCOL_VERSION,
        },
        BrokerMessage::Description(Description {
            id: 3,
            exe: Some("/run/current-system/sw/bin/ssh".into()),
            display: true,
            tty_ok: false,
        }),
        BrokerMessage::Description(Description {
            id: 4,
            exe: None,
            display: false,
            tty_ok: true,
        }),
        BrokerMessage::Answer {
            id: 5,
            answer: Answer::Approved,
        },
        BrokerMessage::Answer {
            id: 6,
            answer: Answer::Denied,
        },
        BrokerMessage::Answer {
            id: 7,
            answer: Answer::Pin(Zeroizing::new(PIN.to_vec())),
        },
        BrokerMessage::Answer {
            id: 8,
            answer: Answer::Cancelled,
        },
        BrokerMessage::Answer {
            id: 9,
            answer: Answer::Unavailable,
        },
    ]
}

#[test]
fn daemon_messages_round_trip_and_reject_damage() {
    for message in daemon_messages() {
        let encoded = message.encode();
        assert_eq!(DaemonMessage::decode(&encoded).unwrap(), message);
        for length in 0..encoded.len() {
            assert!(DaemonMessage::decode(&encoded[..length]).is_err());
        }
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(DaemonMessage::decode(&trailing).is_err());
    }
}

#[test]
fn a_queued_notice_round_trips_and_rejects_damage() {
    let message = DaemonMessage::Queued(Box::new(prompt(PromptKind::Touch)));
    let encoded = message.encode();
    assert_eq!(DaemonMessage::decode(&encoded).unwrap(), message);
    for length in 0..encoded.len() {
        assert!(DaemonMessage::decode(&encoded[..length]).is_err());
    }
}

#[test]
fn broker_messages_round_trip_and_reject_damage() {
    for message in broker_messages() {
        let encoded = message.encode();
        assert_eq!(BrokerMessage::decode(&encoded).unwrap(), message);
        for length in 0..encoded.len() {
            assert!(BrokerMessage::decode(&encoded[..length]).is_err());
        }
        let mut trailing = encoded.to_vec();
        trailing.push(0);
        assert!(BrokerMessage::decode(&trailing).is_err());
    }
}

#[test]
fn limits_are_enforced() {
    let mut long_notice = vec![PROMPT_MESSAGE_TAG, 0, 0, 0, 1, NOTICE_KIND_TAG];
    long_notice.put_str(&"x".repeat(MAXIMUM_TEXT_LENGTH + 1));
    assert!(DaemonMessage::decode(&long_notice).is_err());

    let mut labels = vec![PROMPT_MESSAGE_TAG, 0, 0, 0, 1, NO_DEVICE_KIND_TAG];
    labels.put_u32(u32::try_from(MAXIMUM_LIST_LENGTH + 1).unwrap());
    labels.extend(std::iter::repeat_n([0; 4], MAXIMUM_LIST_LENGTH + 1).flatten());
    assert!(DaemonMessage::decode(&labels).is_err());

    let mut long_labels = vec![PROMPT_MESSAGE_TAG, 0, 0, 0, 1, NO_DEVICE_KIND_TAG];
    let label = "x".repeat(MAXIMUM_TEXT_LENGTH);
    let label_count = MAXIMUM_LIST_TEXT_LENGTH / MAXIMUM_TEXT_LENGTH + 1;
    long_labels.put_u32(u32::try_from(label_count).unwrap());
    for _ in 0..label_count {
        long_labels.put_str(&label);
    }
    assert!(DaemonMessage::decode(&long_labels).is_err());

    let long_pin = BrokerMessage::Answer {
        id: 1,
        answer: Answer::Pin(Zeroizing::new(vec![b'1'; MAXIMUM_PIN_LENGTH + 1])),
    };
    assert!(BrokerMessage::decode(&long_pin.encode()).is_err());

    let mut unknown = BrokerMessage::Answer {
        id: 1,
        answer: Answer::Approved,
    }
    .encode()
    .to_vec();
    *unknown.last_mut().unwrap() = 0x7f;
    assert!(BrokerMessage::decode(&unknown).is_err());
    assert!(BrokerMessage::decode(&[0x7f]).is_err());
    assert!(DaemonMessage::decode(&[0x7f]).is_err());
}

#[test]
fn frames_have_a_size_limit() {
    let mut output = Vec::new();
    assert!(write_frame(&mut output, &vec![0; MAXIMUM_FRAME_LENGTH + 1]).is_err());
    write_frame(&mut output, b"abc").unwrap();
    let frame = read_frame(&mut output.as_slice()).unwrap().unwrap();
    assert_eq!(&frame[..], b"abc");
    assert!(read_frame(&mut [].as_slice()).unwrap().is_none());
    let oversized = u32::try_from(MAXIMUM_FRAME_LENGTH + 1)
        .unwrap()
        .to_be_bytes();
    assert!(read_frame(&mut oversized.as_slice()).is_err());
    assert!(read_frame(&mut [0, 0].as_slice()).is_err());
}

#[test]
fn debug_output_hides_the_pin() {
    let answer = Answer::Pin(Zeroizing::new(PIN.to_vec()));
    let text = format!("{answer:?}");
    assert!(!text.contains("123456"), "{text}");
}

fn answering(answer: Answer) -> Responder {
    Box::new(move |received: &Received| match &received.message {
        DaemonMessage::Prompt(prompt) => vec![BrokerMessage::Answer {
            id: prompt.id,
            answer: answer.clone(),
        }],
        DaemonMessage::Describe { id } => vec![BrokerMessage::Description(Description {
            id: *id,
            exe: Some("/bin/ssh".into()),
            display: false,
            tty_ok: true,
        })],
        _ => Vec::new(),
    })
}

fn silent() -> Responder {
    Box::new(|_: &Received| Vec::new())
}

fn connect(registry: &Arc<BrokerRegistry>, responder: Responder) -> ScriptedBroker {
    let (daemon, broker) = UnixStream::pair().unwrap();
    let scripted = ScriptedBroker::start(broker, responder).unwrap();
    registry.register(daemon, soon(LONG)).unwrap();
    scripted
}

fn wait_until(condition: impl Fn() -> bool) {
    let deadline = soon(LONG);
    while !condition() {
        assert!(
            Instant::now() < deadline,
            "the condition did not become true"
        );
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn without_a_broker_prompts_are_unavailable_at_once() {
    let registry = BrokerRegistry::new();
    let start = Instant::now();
    assert_eq!(
        registry.prompt(prompt(PromptKind::Touch), soon(LONG)),
        Answer::Unavailable
    );
    assert!(start.elapsed() < SHORT);
    let file = File::open("/dev/null").unwrap();
    assert_eq!(registry.describe(file.as_fd(), soon(LONG)), None);
}

#[test]
fn the_broker_answers_prompts() {
    let registry = BrokerRegistry::new();
    let scripted = connect(
        &registry,
        answering(Answer::Pin(Zeroizing::new(PIN.to_vec()))),
    );
    assert!(registry.is_registered());
    let answer = registry.prompt(prompt(PromptKind::Pin { retries: Some(8) }), soon(LONG));
    assert_eq!(answer, Answer::Pin(Zeroizing::new(PIN.to_vec())));
    let received = scripted.received();
    let DaemonMessage::Prompt(sent) = &received[0] else {
        panic!("the broker did not get the prompt: {received:?}");
    };
    assert_ne!(sent.id, 0);
    assert_eq!(sent.kind, PromptKind::Pin { retries: Some(8) });
    assert_eq!(sent.requester, requester());
}

#[test]
fn the_first_broker_wins_until_it_disconnects() {
    let registry = BrokerRegistry::new();
    let first = connect(&registry, answering(Answer::Approved));
    let (daemon, broker) = UnixStream::pair().unwrap();
    let _second = ScriptedBroker::start(broker, answering(Answer::Denied)).unwrap();
    assert!(matches!(
        registry.register(daemon, soon(LONG)),
        Err(RegisterError::AlreadyRegistered)
    ));
    assert_eq!(
        registry.prompt(prompt(PromptKind::Touch), soon(LONG)),
        Answer::Approved
    );
    first.disconnect().unwrap();
    wait_until(|| !registry.is_registered());
    let _third = connect(&registry, answering(Answer::Denied));
    assert_eq!(
        registry.prompt(prompt(PromptKind::Touch), soon(LONG)),
        Answer::Denied
    );
}

#[test]
fn a_refused_prompt_service_receives_the_agent_version() {
    let registry = BrokerRegistry::new();
    let (daemon, mut broker) = UnixStream::pair().unwrap();
    let hello = BrokerMessage::Hello {
        version: PROTOCOL_VERSION + 1,
    };
    write_frame(&mut broker, &hello.encode()).unwrap();
    assert!(matches!(
        registry.register(daemon, soon(LONG)),
        Err(RegisterError::Version(_))
    ));
    let reply = read_frame(&mut broker).unwrap().unwrap();
    assert!(matches!(
        DaemonMessage::decode(&reply).unwrap(),
        DaemonMessage::Hello {
            version: PROTOCOL_VERSION
        }
    ));
    assert!(read_frame(&mut broker).unwrap().is_none());
    assert!(!registry.is_registered());
}

#[test]
fn registration_checks_the_hello() {
    let registry = BrokerRegistry::new();

    let (daemon, mut broker) = UnixStream::pair().unwrap();
    let hello = BrokerMessage::Hello {
        version: PROTOCOL_VERSION + 1,
    };
    write_frame(&mut broker, &hello.encode()).unwrap();
    assert!(matches!(
        registry.register(daemon, soon(LONG)),
        Err(RegisterError::Version(_))
    ));

    let (daemon, mut broker) = UnixStream::pair().unwrap();
    let answer = BrokerMessage::Answer {
        id: 1,
        answer: Answer::Approved,
    };
    write_frame(&mut broker, &answer.encode()).unwrap();
    assert!(matches!(
        registry.register(daemon, soon(LONG)),
        Err(RegisterError::UnexpectedMessage)
    ));

    let (daemon, mut broker) = UnixStream::pair().unwrap();
    write_frame(&mut broker, &[0x7f]).unwrap();
    assert!(matches!(
        registry.register(daemon, soon(LONG)),
        Err(RegisterError::Format(_))
    ));

    let (daemon, _broker) = UnixStream::pair().unwrap();
    let start = Instant::now();
    assert!(matches!(
        registry.register(daemon, soon(SHORT)),
        Err(RegisterError::Io(_))
    ));
    assert!(start.elapsed() < LONG);
    assert!(!registry.is_registered());
}

#[test]
fn the_daemon_sends_its_hello_after_registration() {
    let registry = BrokerRegistry::new();
    let (daemon, mut broker) = UnixStream::pair().unwrap();
    let hello = BrokerMessage::Hello {
        version: PROTOCOL_VERSION,
    };
    write_frame(&mut broker, &hello.encode()).unwrap();
    registry.register(daemon, soon(LONG)).unwrap();
    let reply = read_frame(&mut broker).unwrap().unwrap();
    assert_eq!(
        DaemonMessage::decode(&reply).unwrap(),
        DaemonMessage::Hello {
            version: PROTOCOL_VERSION
        }
    );
}

#[test]
fn an_unanswered_prompt_is_closed_at_the_deadline() {
    let registry = BrokerRegistry::new();
    let scripted = connect(&registry, silent());
    let start = Instant::now();
    assert_eq!(
        registry.prompt(prompt(PromptKind::Touch), soon(SHORT)),
        Answer::Cancelled
    );
    assert!(start.elapsed() >= SHORT);
    assert!(start.elapsed() < LONG);
    wait_until(|| scripted.received().len() == 2);
    let received = scripted.received();
    let DaemonMessage::Prompt(sent) = &received[0] else {
        panic!("{received:?}");
    };
    assert_eq!(received[1], DaemonMessage::Close { id: sent.id });
}

#[test]
fn a_missing_device_notice_expects_no_answer() {
    let registry = BrokerRegistry::new();
    let scripted = connect(&registry, answering(Answer::Cancelled));
    let missing = prompt(PromptKind::NoDevice { labels: Vec::new() });
    registry.device_missing(missing.clone());
    wait_until(|| !scripted.received().is_empty());
    std::thread::sleep(SHORT);
    let received = scripted.received();
    assert_eq!(
        received,
        [DaemonMessage::DeviceMissing(Box::new(missing))],
        "{received:?}"
    );
}

#[test]
fn dropping_a_pending_prompt_closes_it() {
    let registry = BrokerRegistry::new();
    let scripted = connect(&registry, silent());
    let mut pending = registry.open_prompt(prompt(PromptKind::Touch));
    assert_eq!(pending.try_answer(), None);
    let id = pending.id();
    drop(pending);
    wait_until(|| scripted.received().len() == 2);
    assert_eq!(scripted.received()[1], DaemonMessage::Close { id });
}

#[test]
fn an_answered_prompt_waits_until_the_deadline() {
    let registry = BrokerRegistry::new();
    let _scripted = connect(&registry, answering(Answer::Approved));
    let mut pending = registry.open_prompt(prompt(PromptKind::Touch));
    assert_eq!(pending.answer_before(soon(LONG)), Some(Answer::Approved));
    let start = Instant::now();
    assert_eq!(pending.answer_before(soon(SHORT)), None);
    assert!(start.elapsed() >= SHORT);
}

#[test]
fn an_answered_prompt_is_not_closed() {
    let registry = BrokerRegistry::new();
    let scripted = connect(&registry, answering(Answer::Approved));
    let mut pending = registry.open_prompt(prompt(PromptKind::Touch));
    wait_until(|| scripted.received().len() == 1);
    let deadline = soon(LONG);
    let answer = loop {
        if let Some(answer) = pending.try_answer() {
            break answer;
        }
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(5));
    };
    assert_eq!(answer, Answer::Approved);
    drop(pending);
    registry.ticket_used(TicketUse {
        key: key(),
        requester: requester(),
        purpose: Purpose::Unknown,
    });
    wait_until(|| scripted.received().len() == 2);
    assert!(matches!(
        scripted.received()[1],
        DaemonMessage::TicketUsed(_)
    ));
}

#[test]
fn a_disconnect_makes_waiting_prompts_unavailable() {
    let registry = BrokerRegistry::new();
    let scripted = connect(&registry, silent());
    let waiting = {
        let registry = Arc::clone(&registry);
        thread::spawn(move || {
            let start = Instant::now();
            let answer = registry.prompt(prompt(PromptKind::Touch), soon(LONG));
            (answer, start.elapsed())
        })
    };
    wait_until(|| scripted.received().len() == 1);
    scripted.disconnect().unwrap();
    let (answer, elapsed) = waiting.join().unwrap();
    assert_eq!(answer, Answer::Unavailable);
    assert!(elapsed < LONG);
    wait_until(|| !registry.is_registered());
}

#[test]
fn bad_broker_data_closes_the_connection() {
    let registry = BrokerRegistry::new();
    let mut scripted = connect(&registry, silent());
    let pending = registry.open_prompt(prompt(PromptKind::Touch));
    scripted.send_raw(&[0x7f, 1, 2]).unwrap();
    assert_eq!(pending.wait(soon(LONG)), Answer::Unavailable);
    wait_until(|| !registry.is_registered());
}

#[test]
fn a_second_hello_closes_the_connection() {
    let registry = BrokerRegistry::new();
    let mut scripted = connect(&registry, silent());
    scripted
        .send(&BrokerMessage::Hello {
            version: PROTOCOL_VERSION,
        })
        .unwrap();
    wait_until(|| !registry.is_registered());
}

#[test]
fn answers_with_other_ids_or_kinds_are_not_taken() {
    let registry = BrokerRegistry::new();
    let mut scripted = connect(&registry, silent());
    let pending = registry.open_prompt(prompt(PromptKind::Touch));
    let id = pending.id();
    scripted
        .send(&BrokerMessage::Answer {
            id: id + 1000,
            answer: Answer::Approved,
        })
        .unwrap();
    scripted
        .send(&BrokerMessage::Description(Description {
            id,
            exe: None,
            display: false,
            tty_ok: false,
        }))
        .unwrap();
    let mut pending = pending;
    thread::sleep(SHORT);
    assert_eq!(pending.try_answer(), None);
    scripted
        .send(&BrokerMessage::Answer {
            id,
            answer: Answer::Approved,
        })
        .unwrap();
    assert_eq!(pending.wait(soon(LONG)), Answer::Approved);
    assert!(registry.is_registered());
}

#[test]
fn an_answer_does_not_end_a_describe() {
    let registry = BrokerRegistry::new();
    let responder: Responder = Box::new(|received: &Received| match &received.message {
        DaemonMessage::Describe { id } => vec![BrokerMessage::Answer {
            id: *id,
            answer: Answer::Approved,
        }],
        _ => Vec::new(),
    });
    let _scripted = connect(&registry, responder);
    let file = File::open("/proc/self/stat").unwrap();
    let start = Instant::now();
    assert_eq!(registry.describe(file.as_fd(), soon(LONG)), None);
    assert!(start.elapsed() >= DESCRIBE_TIMEOUT);
}

fn oversized_requester() -> Requester {
    Requester {
        comm: "c".repeat(MAXIMUM_FRAME_LENGTH),
        argv: vec!["\u{e9}".repeat(MAXIMUM_FRAME_LENGTH); MAXIMUM_LIST_LENGTH * 2],
        ancestors: vec![
            Ancestor {
                pid: 1,
                comm: "a".repeat(MAXIMUM_FRAME_LENGTH),
            };
            MAXIMUM_LIST_LENGTH * 2
        ],
        tty: Some("t".repeat(MAXIMUM_FRAME_LENGTH)),
        ..requester()
    }
}

#[test]
fn the_encoder_keeps_prompts_inside_the_limits() {
    let mut oversized = prompt(PromptKind::NoDevice {
        labels: vec!["l".repeat(MAXIMUM_FRAME_LENGTH); MAXIMUM_LIST_LENGTH * 2],
    });
    oversized.requester = oversized_requester();
    oversized.key.comment = "k".repeat(MAXIMUM_FRAME_LENGTH);
    oversized.forwarded_via = vec!["f".repeat(MAXIMUM_FRAME_LENGTH); MAXIMUM_LIST_LENGTH * 2];
    let encoded = DaemonMessage::Prompt(Box::new(oversized)).encode();
    assert!(encoded.len() <= MAXIMUM_FRAME_LENGTH);
    let DaemonMessage::Prompt(decoded) = DaemonMessage::decode(&encoded).unwrap() else {
        panic!("the message is not a prompt");
    };
    assert!(decoded.key.comment.ends_with(TRUNCATION_MARK));
    assert!(decoded.key.comment.len() <= MAXIMUM_TEXT_LENGTH);
    assert!(decoded.requester.argv[0].ends_with(TRUNCATION_MARK));
    assert!(decoded.requester.argv[0].starts_with('\u{e9}'));
    let argv_length: usize = decoded.requester.argv.iter().map(String::len).sum();
    assert!(argv_length <= MAXIMUM_LIST_TEXT_LENGTH);
    assert_ne!(decoded.requester.ancestors.len(), 0);
    assert!(decoded.requester.arguments_truncated);

    let mut many = prompt(PromptKind::Touch);
    many.requester.argv = vec![String::new(); MAXIMUM_LIST_LENGTH + 1];
    let encoded = DaemonMessage::Prompt(Box::new(many)).encode();
    let DaemonMessage::Prompt(decoded) = DaemonMessage::decode(&encoded).unwrap() else {
        panic!("the message is not a prompt");
    };
    assert_eq!(decoded.requester.argv.len(), MAXIMUM_LIST_LENGTH);
    assert!(decoded.requester.arguments_truncated);

    let mut marked = prompt(PromptKind::Touch);
    marked.requester.arguments_truncated = true;
    let encoded = DaemonMessage::Prompt(Box::new(marked.clone())).encode();
    assert_eq!(
        DaemonMessage::decode(&encoded).unwrap(),
        DaemonMessage::Prompt(Box::new(marked))
    );
    let complete = prompt(PromptKind::Touch);
    let encoded = DaemonMessage::Prompt(Box::new(complete.clone())).encode();
    assert_eq!(
        DaemonMessage::decode(&encoded).unwrap(),
        DaemonMessage::Prompt(Box::new(complete))
    );
}

#[test]
fn nul_characters_are_replaced() {
    let mut with_nul = prompt(PromptKind::Touch);
    with_nul.key.comment = "a\0b".into();
    with_nul.requester.argv = vec!["\0".into()];
    let encoded = DaemonMessage::Prompt(Box::new(with_nul)).encode();
    let DaemonMessage::Prompt(decoded) = DaemonMessage::decode(&encoded).unwrap() else {
        panic!("the message is not a prompt");
    };
    assert_eq!(decoded.key.comment, "a?b");
    assert_eq!(decoded.requester.argv, ["?"]);
}

#[test]
fn closes_are_sent_when_the_queue_is_full() {
    let registry = BrokerRegistry::new();
    let mut broker = stalled_broker(&registry);
    let pending: Vec<_> = (0..QUEUE_LENGTH * 2)
        .map(|_| registry.open_prompt(prompt(PromptKind::Touch)))
        .filter(|pending| pending.id() != 0)
        .collect();
    let ids: Vec<u32> = pending.iter().map(PendingPrompt::id).collect();
    drop(pending);
    broker.set_read_timeout(Some(LONG)).unwrap();
    let mut closed = Vec::new();
    while closed.len() < ids.len() {
        let frame = read_frame(&mut broker).unwrap().unwrap();
        if let DaemonMessage::Close { id } = DaemonMessage::decode(&frame).unwrap() {
            closed.push(id);
        }
    }
    for id in ids {
        assert!(closed.contains(&id), "{id}");
    }
}

#[test]
fn an_oversized_prompt_keeps_the_broker() {
    let registry = BrokerRegistry::new();
    let _scripted = connect(&registry, answering(Answer::Approved));
    let other = registry.open_prompt(prompt(PromptKind::Touch));
    let mut oversized = prompt(PromptKind::Touch);
    oversized.requester = oversized_requester();
    assert_eq!(registry.prompt(oversized, soon(LONG)), Answer::Approved);
    assert!(registry.is_registered());
    assert_eq!(other.wait(soon(LONG)), Answer::Approved);
}

fn stalled_broker(registry: &Arc<BrokerRegistry>) -> UnixStream {
    let (daemon, mut broker) = UnixStream::pair().unwrap();
    let hello = BrokerMessage::Hello {
        version: PROTOCOL_VERSION,
    };
    write_frame(&mut broker, &hello.encode()).unwrap();
    registry.register(daemon, soon(LONG)).unwrap();
    let mut filler = prompt(PromptKind::Touch);
    filler.requester = oversized_requester();
    for _ in 0..QUEUE_LENGTH * 2 {
        drop(registry.open_prompt(filler.clone()));
    }
    broker
}

#[test]
fn a_stalled_broker_does_not_hold_back_the_deadlines() {
    let registry = BrokerRegistry::new();
    let _broker = stalled_broker(&registry);
    let start = Instant::now();
    let answer = registry.prompt(prompt(PromptKind::Touch), soon(SHORT));
    assert!(matches!(answer, Answer::Cancelled | Answer::Unavailable));
    assert!(start.elapsed() < SHORT + SLACK);
    let file = File::open("/proc/self/stat").unwrap();
    let start = Instant::now();
    assert_eq!(registry.describe(file.as_fd(), soon(LONG)), None);
    assert!(start.elapsed() < DESCRIBE_TIMEOUT + SLACK);
}

#[test]
fn a_slow_hello_does_not_pass_the_deadline() {
    let registry = BrokerRegistry::new();
    let (daemon, mut broker) = UnixStream::pair().unwrap();
    let hello = BrokerMessage::Hello {
        version: PROTOCOL_VERSION,
    };
    let mut frame = Vec::new();
    write_frame(&mut frame, &hello.encode()).unwrap();
    let trickle = thread::spawn(move || {
        for byte in frame {
            if broker.write_all(&[byte]).is_err() {
                break;
            }
            thread::sleep(SHORT / 4);
        }
    });
    let start = Instant::now();
    assert!(registry.register(daemon, soon(SHORT)).is_err());
    assert!(start.elapsed() < SHORT + SLACK);
    assert!(!registry.is_registered());
    trickle.join().unwrap();
}

#[test]
fn describe_passes_the_descriptor_and_is_answered_beside_a_prompt() {
    let registry = BrokerRegistry::new();
    let descriptors = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&descriptors);
    let responder: Responder = Box::new(move |received: &Received| match &received.message {
        DaemonMessage::Describe { id } => {
            let stat = rustix::fs::fstat(&received.descriptors[0]).unwrap();
            seen.lock().unwrap().push((stat.st_dev, stat.st_ino));
            vec![BrokerMessage::Description(Description {
                id: *id,
                exe: Some("/bin/ssh".into()),
                display: true,
                tty_ok: false,
            })]
        }
        _ => Vec::new(),
    });
    let scripted = connect(&registry, responder);
    let pending = registry.open_prompt(prompt(PromptKind::Pin { retries: None }));
    let file = File::open("/dev/null").unwrap();
    let expected = rustix::fs::fstat(&file).unwrap();
    let start = Instant::now();
    let description = registry.describe(file.as_fd(), soon(LONG)).unwrap();
    assert!(start.elapsed() < DESCRIBE_TIMEOUT);
    assert_eq!(description.exe.as_deref(), Some("/bin/ssh"));
    assert!(description.display);
    assert_eq!(
        descriptors.lock().unwrap().as_slice(),
        &[(expected.st_dev, expected.st_ino)]
    );
    drop(pending);
    drop(scripted);
}

#[test]
fn describe_gives_up_after_its_timeout() {
    let registry = BrokerRegistry::new();
    let _scripted = connect(&registry, silent());
    let file = File::open("/dev/null").unwrap();
    let start = Instant::now();
    assert_eq!(registry.describe(file.as_fd(), soon(LONG)), None);
    assert!(start.elapsed() >= DESCRIBE_TIMEOUT);
    assert!(start.elapsed() < LONG);
}

#[test]
fn parallel_prompts_get_their_own_answers() {
    const REQUESTS: u32 = 16;
    let registry = BrokerRegistry::new();
    let responder: Responder = Box::new(|received: &Received| match &received.message {
        DaemonMessage::Prompt(prompt) => {
            let PromptKind::Notice { text } = &prompt.kind else {
                return Vec::new();
            };
            let answer = if text.parse::<u32>().unwrap() % 2 == 0 {
                Answer::Approved
            } else {
                Answer::Denied
            };
            vec![BrokerMessage::Answer {
                id: prompt.id,
                answer,
            }]
        }
        _ => Vec::new(),
    });
    let _scripted = connect(&registry, responder);
    let (sender, receiver) = mpsc::channel();
    for number in 0..REQUESTS {
        let registry = Arc::clone(&registry);
        let sender = sender.clone();
        thread::spawn(move || {
            let text = number.to_string();
            let answer = registry.prompt(prompt(PromptKind::Notice { text }), soon(LONG));
            sender.send((number, answer)).unwrap();
        });
    }
    drop(sender);
    let mut results: Vec<_> = receiver.iter().collect();
    results.sort_by_key(|(number, _)| *number);
    assert_eq!(results.len(), usize::try_from(REQUESTS).unwrap());
    for (number, answer) in results {
        let expected = if number % 2 == 0 {
            Answer::Approved
        } else {
            Answer::Denied
        };
        assert_eq!(answer, expected, "request {number}");
    }
}

#[test]
fn frames_with_a_descriptor_arrive_once() {
    let (mut sender, mut receiver) = UnixStream::pair().unwrap();
    let file = File::open("/dev/null").unwrap();
    frame::send_frame_with_descriptor(&mut sender, b"first", file.as_fd()).unwrap();
    write_frame(&mut sender, b"second").unwrap();
    let first = frame::receive_frame(&mut receiver).unwrap().unwrap();
    assert_eq!(&first.payload[..], b"first");
    assert_eq!(first.descriptors.len(), 1);
    let second = frame::receive_frame(&mut receiver).unwrap().unwrap();
    assert_eq!(&second.payload[..], b"second");
    assert!(second.descriptors.is_empty());
    drop(sender);
    assert!(frame::receive_frame(&mut receiver).unwrap().is_none());
}

fn window_request(details: usize, value: &str) -> WindowRequest {
    WindowRequest {
        id: 3,
        kind: PromptKind::Confirm,
        text: WindowText {
            summary: "The program \"ssh\" asks to use a key.".into(),
            details: (0..details)
                .map(|index| Detail {
                    label: format!("Label {index}"),
                    value: value.into(),
                })
                .collect(),
        },
    }
}

#[test]
fn window_requests_round_trip_and_reject_damage() {
    let request = window_request(2, "\"x: y\"");
    let encoded = request.encode();
    assert_eq!(WindowRequest::decode(&encoded).unwrap(), request);
    for length in 0..encoded.len() {
        assert!(
            WindowRequest::decode(&encoded[..length]).is_err(),
            "{length}"
        );
    }
    let mut extended = encoded;
    extended.push(0);
    assert!(WindowRequest::decode(&extended).is_err());
}

#[test]
fn window_requests_have_limits() {
    let many = window_request(MAXIMUM_DETAILS + 1, "v");
    let kept = WindowRequest::decode(&many.encode()).unwrap();
    assert_eq!(kept.text.details, many.text.details[..MAXIMUM_DETAILS]);

    let long = window_request(MAXIMUM_DETAILS, &"x".repeat(MAXIMUM_WINDOW_TEXT_LENGTH));
    let shortened = WindowRequest::decode(&long.encode()).unwrap();
    assert_eq!(shortened.text.details.len(), MAXIMUM_DETAILS);
    for (index, detail) in shortened.text.details.iter().enumerate() {
        assert_eq!(detail.label, format!("Label {index}"));
        assert_eq!(detail.value.len(), MAXIMUM_DETAIL_LENGTH);
        assert!(detail.value.ends_with(TRUNCATION_MARK));
    }
    let total =
        MAXIMUM_SUMMARY_LENGTH + MAXIMUM_DETAILS * (MAXIMUM_LABEL_LENGTH + MAXIMUM_DETAIL_LENGTH);
    assert!(total <= MAXIMUM_WINDOW_TEXT_LENGTH, "{total}");

    let header = |count: usize| {
        let mut bytes = 3_u32.to_be_bytes().to_vec();
        bytes.push(CONFIRM_KIND_TAG);
        bytes.put_u32(u32::try_from(count).unwrap());
        bytes
    };
    let mut too_many = header(MAXIMUM_DETAILS + 1);
    too_many.put_str("summary");
    assert!(WindowRequest::decode(&too_many).is_err());

    let mut long_summary = header(0);
    long_summary.put_str(&"x".repeat(MAXIMUM_SUMMARY_LENGTH + 1));
    assert!(WindowRequest::decode(&long_summary).is_err());

    let mut long_label = header(1);
    long_label.put_str("summary");
    long_label.put_str(&"x".repeat(MAXIMUM_LABEL_LENGTH + 1));
    long_label.put_str("v");
    assert!(WindowRequest::decode(&long_label).is_err());

    let mut long_value = header(1);
    long_value.put_str("summary");
    long_value.put_str("l");
    long_value.put_str(&"x".repeat(MAXIMUM_DETAIL_LENGTH + 1));
    assert!(WindowRequest::decode(&long_value).is_err());
}
