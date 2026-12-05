#![forbid(unsafe_code)]

use std::hint::black_box;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use agent_crabs::prompt::protocol::{
    Answer, BrokerMessage, DaemonMessage, KeyDescription, Prompt, PromptKind, Purpose,
};
use agent_crabs::prompt::registry::BrokerRegistry;
use agent_crabs::prompt::scripted::{Received, ScriptedBroker};
use agent_crabs::requester::{Ancestor, Requester};
use criterion::{Criterion, criterion_group, criterion_main};
use zeroize::Zeroizing;

const TIMEOUT: Duration = Duration::from_secs(5);

fn prompt() -> Prompt {
    Prompt {
        id: 0,
        kind: PromptKind::Pin { retries: Some(8) },
        key: KeyDescription {
            comment: "alice@laptop".into(),
            fingerprint: "SHA256:VmRo3hPj8ZlHoXOfRSnHi3AbvJZ8NTnsXFl3n7kO7Uo".into(),
            algorithm: "ssh-mldsa44-ed25519".into(),
        },
        requester: Requester {
            pid: 4242,
            uid: 1000,
            comm: "git".into(),
            argv: vec![
                "/run/current-system/sw/bin/git".into(),
                "commit".into(),
                "-S".into(),
            ],
            arguments_truncated: false,
            ancestors: vec![
                Ancestor {
                    pid: 4000,
                    comm: "bash".into(),
                },
                Ancestor {
                    pid: 3000,
                    comm: "konsole".into(),
                },
            ],
            tty: Some("/dev/pts/3".into()),
        },
        purpose: Purpose::Signature {
            namespace: "git".into(),
        },
        forwarded_via: Vec::new(),
    }
}

fn codec(criterion: &mut Criterion) {
    let message = DaemonMessage::Prompt(Box::new(prompt()));
    let encoded = message.encode();
    let answer = BrokerMessage::Answer {
        id: 7,
        answer: Answer::Pin(Zeroizing::new(b"123456".to_vec())),
    };
    let encoded_answer = answer.encode();
    criterion.bench_function("prompt/encode_prompt", |bench| {
        bench.iter(|| black_box(black_box(&message).encode()));
    });
    criterion.bench_function("prompt/decode_prompt", |bench| {
        bench.iter(|| black_box(DaemonMessage::decode(black_box(&encoded)).unwrap()));
    });
    criterion.bench_function("prompt/encode_pin_answer", |bench| {
        bench.iter(|| black_box(black_box(&answer).encode()));
    });
    criterion.bench_function("prompt/decode_pin_answer", |bench| {
        bench.iter(|| black_box(BrokerMessage::decode(black_box(&encoded_answer)).unwrap()));
    });
}

fn round_trip(criterion: &mut Criterion) {
    let registry = BrokerRegistry::new();
    let (daemon, broker) = UnixStream::pair().unwrap();
    let _broker = ScriptedBroker::start(
        broker,
        Box::new(|received: &Received| match &received.message {
            DaemonMessage::Prompt(prompt) => vec![BrokerMessage::Answer {
                id: prompt.id,
                answer: Answer::Approved,
            }],
            _ => Vec::new(),
        }),
    )
    .unwrap();
    registry.register(daemon, Instant::now() + TIMEOUT).unwrap();
    let template = prompt();
    criterion.bench_function("prompt/round_trip", |bench| {
        bench.iter(|| black_box(registry.prompt(template.clone(), Instant::now() + TIMEOUT)));
    });
}

criterion_group!(benches, codec, round_trip);
criterion_main!(benches);
