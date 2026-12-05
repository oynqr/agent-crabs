#![forbid(unsafe_code)]

use std::io::{Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use agent_crabs::daemon::activation;
use agent_crabs::daemon::keys::KeyStore;
use agent_crabs::daemon::server::{Daemon, MAXIMUM_CONNECTIONS, UnavailableSigner};
use agent_crabs::prompt::BrokerRegistry;

const REQUEST_IDENTITIES_FRAME: [u8; 5] = [0, 0, 0, 1, 11];
const EMPTY_IDENTITIES_ANSWER_LENGTH: usize = 9;
const SETTLE_TIME: Duration = Duration::from_millis(500);
const START_TIMEOUT: Duration = Duration::from_secs(5);
const KIB: u64 = 1024;

#[derive(Debug, Clone, Copy)]
struct Usage {
    resident: u64,
    threads: u64,
}

fn field(status: &str, name: &str) -> u64 {
    status
        .lines()
        .find_map(|line| line.strip_prefix(name))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|value| value.parse().ok())
        .unwrap()
}

fn usage() -> Usage {
    thread::sleep(SETTLE_TIME);
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    Usage {
        resident: field(&status, "VmRSS:") * KIB,
        threads: field(&status, "Threads:"),
    }
}

fn report(name: &str, before: Usage, after: Usage, count: usize) {
    let count = u64::try_from(count).unwrap();
    let resident = after.resident.saturating_sub(before.resident);
    println!(
        "{name}: {count} connections, {} threads more, {} KiB more resident, {} bytes per connection",
        after.threads - before.threads,
        resident / KIB,
        resident / count
    );
}

fn main() {
    let directory =
        std::env::temp_dir().join(format!("agent-crabs-connections-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir(&directory).unwrap();
    let agent: PathBuf = directory.join("agent.sock");
    let listeners = activation::bind(&agent, &directory.join("prompt.sock")).unwrap();
    let daemon = Daemon::new(
        rustix::process::getuid().as_raw(),
        KeyStore::default(),
        BrokerRegistry::new(),
        Box::new(UnavailableSigner),
    );
    thread::spawn(move || daemon.run(listeners));
    let deadline = Instant::now() + START_TIMEOUT;
    while UnixStream::connect(&agent).is_err() {
        assert!(Instant::now() < deadline);
        thread::yield_now();
    }

    let start = usage();
    let idle: Vec<UnixStream> = (0..MAXIMUM_CONNECTIONS)
        .map(|_| UnixStream::connect(&agent).unwrap())
        .collect();
    let opened = usage();
    report("idle", start, opened, idle.len());
    drop(idle);
    let closed = usage();

    let mut used: Vec<UnixStream> = (0..MAXIMUM_CONNECTIONS)
        .map(|_| UnixStream::connect(&agent).unwrap())
        .collect();
    for stream in &mut used {
        stream.write_all(&REQUEST_IDENTITIES_FRAME).unwrap();
        let mut answer = [0; EMPTY_IDENTITIES_ANSWER_LENGTH];
        stream.read_exact(&mut answer).unwrap();
    }
    let answered = usage();
    report("used", closed, answered, used.len());
    drop(used);
    let _ = std::fs::remove_dir_all(directory);
}
