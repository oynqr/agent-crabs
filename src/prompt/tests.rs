use std::fs::File;
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use super::frame::{self, MAXIMUM_FRAME_LENGTH, read_frame, write_frame};
use super::protocol::{
    Answer, BrokerMessage, DaemonMessage, Description, KeyDescription, MAXIMUM_LIST_LENGTH,
    MAXIMUM_PIN_LENGTH, MAXIMUM_TEXT_LENGTH, PROTOCOL_VERSION, Prompt, PromptKind, Purpose,
    TicketUse,
};
use super::registry::{BrokerRegistry, DESCRIBE_TIMEOUT, RegisterError};
use super::scripted::{Received, Responder, ScriptedBroker};
use crate::requester::{Ancestor, Requester};

const LONG: Duration = Duration::from_secs(5);
const SHORT: Duration = Duration::from_millis(300);
const PIN: &[u8] = b"123456";

fn soon(duration: Duration) -> Instant {
    Instant::now() + duration
}

fn requester() -> Requester {
    Requester {
        pid: 4242,
        uid: 1000,
        comm: "ssh".into(),
        argv: vec!["ssh".into(), "host.example".into()],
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
    let long_text = "x".repeat(MAXIMUM_TEXT_LENGTH + 1);
    let mut long_comment = prompt(PromptKind::Touch);
    long_comment.key.comment = long_text;
    let encoded = DaemonMessage::Prompt(Box::new(long_comment)).encode();
    assert!(DaemonMessage::decode(&encoded).is_err());

    let mut many = prompt(PromptKind::Touch);
    many.requester.argv = vec![String::new(); MAXIMUM_LIST_LENGTH + 1];
    let encoded = DaemonMessage::Prompt(Box::new(many)).encode();
    assert!(DaemonMessage::decode(&encoded).is_err());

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
    assert_eq!(pending.wait(soon(LONG)), Answer::Unavailable);
    assert!(registry.is_registered());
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
