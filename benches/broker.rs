#![forbid(unsafe_code)]

use std::hint::black_box;
use std::os::fd::AsFd as _;
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use agent_crabs::broker::dbus::{Bus, filter_environment};
use agent_crabs::broker::notices::{Coalescer, MAXIMUM_GROUPS, Notice, NotificationId};
use agent_crabs::broker::present::{NoNotifier, NoWindow, Notifier, notice_text};
use agent_crabs::broker::sanitize::clean;
use agent_crabs::broker::{serve, tty};
use agent_crabs::prompt::frame::{read_frame, write_frame};
use agent_crabs::prompt::protocol::{
    Answer, DaemonMessage, KeyDescription, PROTOCOL_VERSION, Prompt, PromptKind, Purpose, TicketUse,
};
use agent_crabs::prompt::registry::BrokerRegistry;
use agent_crabs::requester::{Ancestor, Requester};
use criterion::{BatchSize, Criterion, criterion_group, criterion_main};
use rustix::process::{Pid, PidfdFlags, pidfd_open};

const TIMEOUT: Duration = Duration::from_secs(5);
const ENVIRONMENT_ENTRIES: usize = 60;
const BURST_LENGTH: u32 = 130;
const BURST_SPACING: Duration = Duration::from_millis(900);
const NOTIFY_LATENCY: Duration = Duration::from_millis(2);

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

fn ticket_use(program: &str, pid: u32) -> TicketUse {
    let request = prompt();
    let mut requester = request.requester;
    requester.comm = program.into();
    requester.pid = pid;
    TicketUse {
        key: request.key,
        requester,
        purpose: request.purpose,
    }
}

fn used(program: &str, pid: u32) -> Notice {
    Notice::TicketUsed(Box::new(ticket_use(program, pid)))
}

fn shown_count() -> impl FnMut(&Notice, u32, Option<NotificationId>) -> Option<NotificationId> {
    |_, count, replaces| Some(replaces.unwrap_or(count))
}

fn coalescing(criterion: &mut Criterion) {
    let burst: Vec<Notice> = (0..BURST_LENGTH)
        .map(|pid| used("ssh-keygen", pid))
        .collect();
    criterion.bench_function("broker/coalesce_burst", |bench| {
        bench.iter_batched(
            || burst.clone(),
            |notices| {
                let start = Instant::now();
                let mut coalescer = Coalescer::default();
                let mut show = shown_count();
                for (step, notice) in (0..BURST_LENGTH).zip(notices) {
                    coalescer.receive(notice, start + BURST_SPACING * step, &mut show);
                }
                coalescer.finish(start + BURST_SPACING * BURST_LENGTH, &mut show);
            },
            BatchSize::SmallInput,
        );
    });
    let programs: Vec<Notice> = (0..MAXIMUM_GROUPS)
        .map(|index| used(&format!("program-{index}"), 1))
        .collect();
    criterion.bench_function("broker/coalesce_full_groups", |bench| {
        let start = Instant::now();
        let mut coalescer = Coalescer::default();
        let mut show = shown_count();
        for notice in &programs {
            coalescer.receive(notice.clone(), start, &mut show);
        }
        let last = programs.last().unwrap();
        bench.iter_batched(
            || last.clone(),
            |notice| coalescer.receive(black_box(notice), start, &mut show),
            BatchSize::SmallInput,
        );
    });
    let repeated = used("ssh-keygen", 4711);
    criterion.bench_function("broker/notice_text_repeated", |bench| {
        bench.iter(|| black_box(notice_text(black_box(&repeated), BURST_LENGTH)));
    });
}

struct SlowNotifier {
    calls: AtomicU32,
}

impl Notifier for SlowNotifier {
    fn notify(&self, _: &str, _: &str, replaces: Option<NotificationId>) -> Option<NotificationId> {
        thread::sleep(NOTIFY_LATENCY);
        let call = self.calls.fetch_add(1, Ordering::Relaxed) + 1;
        Some(replaces.unwrap_or(call))
    }
}

fn burst_through_the_prompt_service(notifier: &Arc<SlowNotifier>, frames: &[Vec<u8>]) {
    let (mut daemon, broker) = UnixStream::pair().unwrap();
    let served_notifier = Arc::clone(notifier) as Arc<dyn Notifier>;
    let served = thread::spawn(move || serve(broker, Arc::new(NoWindow), served_notifier));
    read_frame(&mut daemon).unwrap().unwrap();
    let greeting = DaemonMessage::Hello {
        version: PROTOCOL_VERSION,
    };
    write_frame(&mut daemon, &greeting.encode()).unwrap();
    for frame in frames {
        write_frame(&mut daemon, frame).unwrap();
    }
    drop(daemon);
    served.join().unwrap().unwrap();
}

fn notice_bursts(criterion: &mut Criterion) {
    let frames: Vec<Vec<u8>> = (0..BURST_LENGTH)
        .map(|pid| DaemonMessage::TicketUsed(Box::new(ticket_use("ssh-keygen", pid))).encode())
        .collect();
    let notifier = Arc::new(SlowNotifier {
        calls: AtomicU32::new(0),
    });
    burst_through_the_prompt_service(&notifier, &frames);
    eprintln!(
        "a burst of {BURST_LENGTH} ticket notices made {} notification calls",
        notifier.calls.load(Ordering::Relaxed)
    );
    let mut group = criterion.benchmark_group("broker");
    group.sample_size(10);
    group.bench_function("ticket_notice_burst", |bench| {
        bench.iter(|| burst_through_the_prompt_service(&notifier, &frames));
    });
    group.finish();
}

criterion_group!(
    benches,
    round_trips,
    texts,
    session_bus,
    coalescing,
    notice_bursts
);
criterion_main!(benches);
