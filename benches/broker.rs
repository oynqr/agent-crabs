#![forbid(unsafe_code)]

use std::hint::black_box;
use std::os::fd::AsFd as _;
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use agent_crabs::broker::dbus::{Bus, filter_environment};
use agent_crabs::broker::present::{NoNotifier, NoWindow};
use agent_crabs::broker::sanitize::clean;
use agent_crabs::broker::{serve, tty};
use agent_crabs::prompt::protocol::{Answer, KeyDescription, Prompt, PromptKind, Purpose};
use agent_crabs::prompt::registry::BrokerRegistry;
use agent_crabs::requester::{Ancestor, Requester};
use criterion::{Criterion, criterion_group, criterion_main};
use rustix::process::{Pid, PidfdFlags, pidfd_open};

const TIMEOUT: Duration = Duration::from_secs(5);
const ENVIRONMENT_ENTRIES: usize = 60;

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
            pid: std::process::id(),
            uid: rustix::process::getuid().as_raw(),
            comm: "git".into(),
            argv: vec![
                "/run/current-system/sw/bin/git".into(),
                "commit".into(),
                "-S".into(),
                "-m".into(),
                "fix: a commit message with \u{e9} and \u{4e2d}".into(),
            ],
            arguments_truncated: false,
            ancestors: vec![Ancestor {
                pid: 4000,
                comm: "bash".into(),
            }],
            tty: None,
        },
        purpose: Purpose::Signature {
            namespace: "git".into(),
        },
        forwarded_via: vec!["SHA256:VmRo3hPj8ZlHoXOfRSnHi3AbvJZ8NTnsXFl3n7kO7Uo".into()],
    }
}

fn connected() -> Arc<BrokerRegistry> {
    let (daemon, broker) = UnixStream::pair().unwrap();
    thread::spawn(move || {
        let _ = serve(broker, Arc::new(NoWindow), Arc::new(NoNotifier));
    });
    let registry = BrokerRegistry::new();
    registry.register(daemon, Instant::now() + TIMEOUT).unwrap();
    registry
}

fn round_trips(criterion: &mut Criterion) {
    let registry = connected();
    let request = prompt();
    criterion.bench_function("broker/prompt_round_trip", |bench| {
        bench.iter(|| {
            let answer = registry.prompt(request.clone(), Instant::now() + TIMEOUT);
            assert_eq!(answer, Answer::Unavailable);
        });
    });
    let pid = Pid::from_raw(i32::try_from(std::process::id()).unwrap()).unwrap();
    let pidfd = pidfd_open(pid, PidfdFlags::empty()).unwrap();
    criterion.bench_function("broker/describe_round_trip", |bench| {
        bench.iter(|| {
            black_box(
                registry
                    .describe(pidfd.as_fd(), Instant::now() + TIMEOUT)
                    .unwrap(),
            )
        });
    });
}

fn texts(criterion: &mut Criterion) {
    let request = prompt();
    criterion.bench_function("broker/clean", |bench| {
        bench.iter(|| black_box(clean(black_box(&request.requester.argv[4]))));
    });
    criterion.bench_function("broker/request_text", |bench| {
        bench.iter(|| {
            black_box(tty::request_text(
                black_box(&request),
                Some("/run/current-system/sw/bin/git"),
                1,
            ))
        });
    });
    let mut entries: Vec<String> = (0..ENVIRONMENT_ENTRIES)
        .map(|index| format!("VARIABLE_{index}=/some/value/{index}"))
        .collect();
    entries.extend(
        [
            "WAYLAND_DISPLAY=wayland-0",
            "XDG_RUNTIME_DIR=/run/user/1000",
            "LANG=en_US.UTF-8",
            "LC_TIME=de_DE.UTF-8",
        ]
        .map(str::to_owned),
    );
    criterion.bench_function("broker/filter_environment", |bench| {
        bench.iter(|| black_box(filter_environment(black_box(&entries))));
    });
}

fn session_bus(criterion: &mut Criterion) {
    let bus = Bus::start().unwrap();
    if bus.graphical_environment().is_none() {
        return;
    }
    criterion.bench_function("broker/manager_environment", |bench| {
        bench.iter(|| black_box(bus.graphical_environment().unwrap()));
    });
}

criterion_group!(benches, round_trips, texts, session_bus);
criterion_main!(benches);
