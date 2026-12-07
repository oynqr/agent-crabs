#![forbid(unsafe_code)]

use std::fs;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use agent_crabs::prompt::frame::{read_frame, write_frame};
use agent_crabs::prompt::protocol::{
    BrokerMessage, Detail, PROTOCOL_VERSION, PromptKind, WindowRequest, WindowText,
};
use criterion::{Criterion, criterion_group, criterion_main};

const EXECUTABLE_VARIABLE: &str = "AGENT_CRABS_EXECUTABLE";
const QT_PLUGIN_PATH: &str = env!("AGENT_CRABS_QT_PLUGIN_PATH");
const SAMPLES: usize = 10;
const MEASUREMENT: Duration = Duration::from_secs(30);
const PRIVATE_DIRECTORY_MODE: u32 = 0o700;
const RESIDENT_FIELD: &str = "VmRSS:";
const PEAK_FIELD: &str = "VmHWM:";

static DIRECTORIES: AtomicUsize = AtomicUsize::new(0);

struct Window(Child);

impl Drop for Window {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "agent-crabs-window-bench-{}-{name}-{}",
            std::process::id(),
            DIRECTORIES.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new()
            .mode(PRIVATE_DIRECTORY_MODE)
            .create(&path)
            .unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn executable() -> PathBuf {
    std::env::var_os(EXECUTABLE_VARIABLE).map_or_else(
        || panic!("set {EXECUTABLE_VARIABLE} to the agent-crabs executable"),
        PathBuf::from,
    )
}

fn request() -> Vec<u8> {
    WindowRequest {
        id: 1,
        kind: PromptKind::Pin { retries: Some(8) },
        text: WindowText {
            summary: "the program \"git\" (process 4242) asks to use the key \"alice@laptop\" (ssh-mldsa44-ed25519, SHA256:VmRo3hPj8ZlHoXOfRSnHi3AbvJZ8NTnsXFl3n7kO7Uo) for a signature in the namespace \"git\".".into(),
            details: vec![Detail {
                label: "Command".into(),
                value: "\"git commit -S\"".into(),
            }],
        },
    }
    .encode()
}

fn status_kib(pid: u32, field: &str) -> u64 {
    fs::read_to_string(format!("/proc/{pid}/status"))
        .unwrap()
        .lines()
        .find_map(|line| line.strip_prefix(field))
        .and_then(|value| value.trim().strip_suffix("kB"))
        .and_then(|value| value.trim().parse().ok())
        .unwrap()
}

fn open(executable: &Path, runtime: &Path, cache: &Path, request: &[u8]) -> (Window, Duration) {
    let started = Instant::now();
    let mut window = Window(
        Command::new(executable)
            .arg("prompt-window")
            .env_clear()
            .env("QT_QPA_PLATFORM", "offscreen")
            .env("QT_PLUGIN_PATH", QT_PLUGIN_PATH)
            .env("XDG_RUNTIME_DIR", runtime)
            .env("XDG_CACHE_HOME", cache)
            .env("HOME", runtime)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let mut stdin = window.0.stdin.take().unwrap();
    write_frame(&mut stdin, request).unwrap();
    let mut stdout = window.0.stdout.take().unwrap();
    let frame = read_frame(&mut stdout).unwrap().unwrap();
    let elapsed = started.elapsed();
    assert_eq!(
        BrokerMessage::decode(&frame).unwrap(),
        BrokerMessage::Hello {
            version: PROTOCOL_VERSION,
        }
    );
    drop(stdin);
    (window, elapsed)
}

fn window(criterion: &mut Criterion) {
    let executable = executable();
    let request = request();
    let runtime = Scratch::new("runtime");
    let warm_cache = Scratch::new("cache");
    drop(open(&executable, &runtime.0, &warm_cache.0, &request));

    let (shown, _) = open(&executable, &runtime.0, &warm_cache.0, &request);
    let pid = shown.0.id();
    eprintln!(
        "prompt window memory: resident {} KiB, peak {} KiB",
        status_kib(pid, RESIDENT_FIELD),
        status_kib(pid, PEAK_FIELD)
    );
    drop(shown);

    let mut group = criterion.benchmark_group("window");
    group.sample_size(SAMPLES).measurement_time(MEASUREMENT);
    group.bench_function("ready_warm_cache", |bencher| {
        bencher.iter_custom(|iterations| {
            (0..iterations)
                .map(|_| open(&executable, &runtime.0, &warm_cache.0, &request).1)
                .sum()
        });
    });
    group.bench_function("ready_cold_cache", |bencher| {
        bencher.iter_custom(|iterations| {
            (0..iterations)
                .map(|_| {
                    let cold_cache = Scratch::new("cold");
                    open(&executable, &runtime.0, &cold_cache.0, &request).1
                })
                .sum()
        });
    });
    group.finish();
}

criterion_group!(benches, window);
criterion_main!(benches);
