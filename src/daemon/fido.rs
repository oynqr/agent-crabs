use std::collections::BTreeSet;
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use super::log;
use crate::ctap::CtapError;
use crate::ctap::hid::Packet;
use crate::ctap::hidraw::{self, DeviceEntry, HidrawTransport};
use crate::ctap::select::Hotplug;
use crate::ctap::{Device, Info, Transport, get_info};

pub(crate) type AnyTransport = Box<dyn Transport + Send>;

const OPEN_SHARE_DIVISOR: u32 = 2;
const IDLE_LIFETIME: Duration = Duration::from_secs(20);
const REUSE_LIMIT: Duration = Duration::from_millis(500);

static BUSY_PATHS: BusyPaths = BusyPaths::new();
static IDLE_FILES: IdleFiles<HidrawTransport> = IdleFiles::new();

struct IdleFile<T> {
    path: PathBuf,
    file: T,
    until: Instant,
}

struct IdleState<T> {
    files: Vec<IdleFile<T>>,
    reaping: bool,
}

struct IdleFiles<T>(Mutex<IdleState<T>>);

impl<T> IdleFiles<T> {
    const fn new() -> Self {
        Self(Mutex::new(IdleState {
            files: Vec::new(),
            reaping: false,
        }))
    }

    fn state(&self) -> MutexGuard<'_, IdleState<T>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn take(&self, path: &Path, now: Instant) -> Option<T> {
        let mut state = self.state();
        let index = state.files.iter().position(|idle| idle.path == path)?;
        let idle = state.files.swap_remove(index);
        drop(state);
        (idle.until > now).then_some(idle.file)
    }

    fn keep(&self, path: PathBuf, file: T, now: Instant) -> bool {
        let mut state = self.state();
        let replaced = state
            .files
            .iter()
            .position(|idle| idle.path == path)
            .map(|index| state.files.swap_remove(index));
        state.files.push(IdleFile {
            path,
            file,
            until: now + IDLE_LIFETIME,
        });
        let start_reaper = !state.reaping;
        state.reaping = true;
        drop(state);
        drop(replaced);
        start_reaper
    }

    fn expire(&self, now: Instant) -> Option<Instant> {
        let mut state = self.state();
        let (kept, expired): (Vec<_>, Vec<_>) = std::mem::take(&mut state.files)
            .into_iter()
            .partition(|idle| idle.until > now);
        state.files = kept;
        let next = state.files.iter().map(|idle| idle.until).min();
        state.reaping = next.is_some();
        drop(state);
        drop(expired);
        next
    }

    fn clear(&self) {
        let mut state = self.state();
        let files = std::mem::take(&mut state.files);
        state.reaping = false;
        drop(state);
        drop(files);
    }
}

fn keep_idle(path: PathBuf, transport: HidrawTransport) {
    if !IDLE_FILES.keep(path, transport, Instant::now()) {
        return;
    }
    let reaper = thread::Builder::new().name("fido-idle".into()).spawn(|| {
        while let Some(next) = IDLE_FILES.expire(Instant::now()) {
            thread::sleep(next.saturating_duration_since(Instant::now()));
        }
    });
    if let Err(error) = reaper {
        log::warning(format_args!(
            "the security keys aren't kept open: no thread: {error}"
        ));
        IDLE_FILES.clear();
    }
}

struct PooledTransport {
    path: PathBuf,
    transport: Option<HidrawTransport>,
    healthy: bool,
    proven: Arc<AtomicBool>,
}

impl PooledTransport {
    fn boxed(path: &Path, transport: HidrawTransport, proven: Arc<AtomicBool>) -> AnyTransport {
        Box::new(Self {
            path: path.to_path_buf(),
            transport: Some(transport),
            healthy: true,
            proven,
        })
    }

    fn transport(&mut self) -> io::Result<&mut HidrawTransport> {
        self.transport
            .as_mut()
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotConnected))
    }
}

impl Transport for PooledTransport {
    fn send(&mut self, packet: &Packet) -> io::Result<()> {
        let sent = self.transport()?.send(packet);
        self.healthy &= sent.is_ok();
        sent
    }

    fn receive(&mut self, deadline: Instant) -> io::Result<Option<Packet>> {
        let received = self.transport()?.receive(deadline);
        self.healthy &= received.is_ok();
        received
    }
}

impl Drop for PooledTransport {
    fn drop(&mut self) {
        if let Some(transport) = self.transport.take()
            && self.healthy
            && self.proven.load(Ordering::Acquire)
            && !thread::panicking()
        {
            keep_idle(std::mem::take(&mut self.path), transport);
        }
    }
}

fn open_pooled(
    entry: &DeviceEntry,
    transport: HidrawTransport,
    deadline: Instant,
) -> Result<Candidate, CtapError> {
    let proven = Arc::new(AtomicBool::new(false));
    let pooled = PooledTransport::boxed(&entry.path, transport, Arc::clone(&proven));
    let candidate = open_candidate(entry.name.clone(), pooled, deadline)?;
    proven.store(true, Ordering::Release);
    Ok(candidate)
}

fn open_or_reuse(path: &Path) -> io::Result<(HidrawTransport, bool)> {
    if let Some(mut transport) = IDLE_FILES.take(path, Instant::now()) {
        match transport.discard_pending() {
            Ok(()) => return Ok((transport, true)),
            Err(error) => log::info(format_args!(
                "the open security key {} is opened again: {error}",
                path.display()
            )),
        }
    }
    HidrawTransport::open(path).map(|transport| (transport, false))
}

struct BusyPaths(Mutex<BTreeSet<PathBuf>>);

impl BusyPaths {
    const fn new() -> Self {
        Self(Mutex::new(BTreeSet::new()))
    }

    fn claim(&self, path: &Path) -> Option<BusyClaim<'_>> {
        let mut paths = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        paths.insert(path.to_path_buf()).then(|| BusyClaim {
            paths: self,
            path: path.to_path_buf(),
        })
    }
}

struct BusyClaim<'paths> {
    paths: &'paths BusyPaths,
    path: PathBuf,
}

impl Drop for BusyClaim<'_> {
    fn drop(&mut self) {
        self.paths
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.path);
    }
}

pub(crate) struct Candidate {
    pub label: String,
    pub device: Device<AnyTransport>,
    pub info: Info,
}

pub(crate) trait DeviceSource: Send + Sync {
    fn open(&self, deadline: Instant) -> Vec<Candidate>;

    fn close_idle(&self) {}

    fn hotplug(&self) -> Option<Hotplug> {
        None
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct HidrawSource;

pub(crate) fn open_candidate(
    label: String,
    transport: AnyTransport,
    deadline: Instant,
) -> Result<Candidate, crate::ctap::CtapError> {
    let mut device = Device::open(transport, deadline)?;
    let info = get_info(&mut device, deadline)?;
    Ok(Candidate {
        label,
        device,
        info,
    })
}

pub(crate) fn open_deadline(now: Instant, deadline: Instant) -> Instant {
    now + deadline.saturating_duration_since(now) / OPEN_SHARE_DIVISOR
}

pub(crate) fn open_in_parallel<Item, Opened>(
    items: Vec<Item>,
    deadline: Instant,
    open: impl Fn(Item) -> Option<Opened> + Send + Sync + 'static,
) -> Vec<Opened>
where
    Item: Send + 'static,
    Opened: Send + 'static,
{
    let open = Arc::new(open);
    let (sender, receiver) = mpsc::channel();
    let mut started = 0;
    for (index, item) in items.into_iter().enumerate() {
        let open = Arc::clone(&open);
        let sender = sender.clone();
        let spawned = thread::Builder::new()
            .name("fido-open".into())
            .spawn(move || {
                let opened = catch_unwind(AssertUnwindSafe(|| open(item)));
                let _ = sender.send((index, opened));
            });
        match spawned {
            Ok(_) => started += 1,
            Err(error) => log::warning(format_args!(
                "a security key wasn't opened: no thread: {error}"
            )),
        }
    }
    drop(sender);
    let mut results = Vec::with_capacity(started);
    while results.len() < started {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match receiver.recv_timeout(remaining) {
            Ok((index, Ok(opened))) => results.push((index, opened)),
            Ok((index, Err(_))) => {
                log::error(format_args!("opening a security key failed unexpectedly"));
                results.push((index, None));
            }
            Err(_) => {
                let silent = started - results.len();
                log::info(format_args!(
                    "{silent} {} didn't answer in time",
                    if silent == 1 {
                        "security key"
                    } else {
                        "security keys"
                    }
                ));
                break;
            }
        }
    }
    results.sort_unstable_by_key(|(index, _)| *index);
    results
        .into_iter()
        .filter_map(|(_, opened)| opened)
        .collect()
}

impl DeviceSource for HidrawSource {
    fn open(&self, deadline: Instant) -> Vec<Candidate> {
        let entries = match hidraw::enumerate() {
            Ok(entries) => entries,
            Err(error) => {
                log::warning(format_args!("the security keys can't be listed: {error}"));
                return Vec::new();
            }
        };
        let claimed = entries
            .into_iter()
            .filter_map(|entry| {
                let claim = BUSY_PATHS.claim(&entry.path);
                if claim.is_none() {
                    log::info(format_args!(
                        "the security key {} is still busy with an earlier request",
                        entry.path.display()
                    ));
                }
                claim.map(|claim| (entry, claim))
            })
            .collect();
        let files = open_in_parallel(claimed, deadline, |(entry, claim)| {
            open_or_reuse(&entry.path)
                .inspect_err(|error| {
                    log::info(format_args!(
                        "the security key {} can't be opened: {error}",
                        entry.path.display()
                    ));
                })
                .ok()
                .map(|(transport, reused)| (entry, claim, transport, reused))
        });
        open_in_parallel(files, deadline, move |(entry, _busy, transport, reused)| {
            let first_deadline = if reused {
                deadline.min(Instant::now() + REUSE_LIMIT)
            } else {
                deadline
            };
            let opened = match open_pooled(&entry, transport, first_deadline) {
                Err(error)
                    if reused && !matches!(error, CtapError::Busy | CtapError::Status(_)) =>
                {
                    log::info(format_args!(
                        "the open security key {} is opened again: {error}",
                        entry.path.display()
                    ));
                    HidrawTransport::open(&entry.path)
                        .map_err(CtapError::Io)
                        .and_then(|transport| open_pooled(&entry, transport, deadline))
                }
                other => other,
            };
            opened
                .inspect_err(|error| {
                    log::info(format_args!(
                        "the security key {} isn't usable: {error}",
                        entry.path.display()
                    ));
                })
                .ok()
        })
    }

    fn close_idle(&self) {
        IDLE_FILES.clear();
    }

    fn hotplug(&self) -> Option<Hotplug> {
        Hotplug::new(Path::new(hidraw::DEVICE_DIRECTORY))
            .inspect_err(|error| {
                log::warning(format_args!("new security keys can't be detected: {error}"));
            })
            .ok()
    }
}

type Job = Box<dyn FnOnce() + Send>;

pub(crate) struct FidoManager {
    jobs: Sender<(Instant, Job)>,
}

impl FidoManager {
    pub fn start() -> io::Result<Self> {
        let (jobs, receiver) = mpsc::channel::<(Instant, Job)>();
        thread::Builder::new().name("fido".into()).spawn(move || {
            while let Ok((deadline, job)) = receiver.recv() {
                if Instant::now() < deadline && catch_unwind(AssertUnwindSafe(job)).is_err() {
                    log::error(format_args!("a security key operation failed unexpectedly"));
                }
            }
        })?;
        Ok(Self { jobs })
    }

    pub fn run<R: Send + 'static>(
        &self,
        deadline: Instant,
        work: impl FnOnce() -> R + Send + 'static,
    ) -> Option<R> {
        let (sender, receiver) = mpsc::sync_channel(1);
        let job: Job = Box::new(move || {
            let _ = sender.send(work());
        });
        self.jobs.send((deadline, job)).ok()?;
        let timeout = deadline
            .checked_duration_since(Instant::now())
            .unwrap_or(Duration::ZERO);
        receiver.recv_timeout(timeout).ok()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use std::fs::File;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    use std::path::Path;
    use std::sync::atomic::AtomicBool;

    use super::{
        BusyPaths, IDLE_FILES, IDLE_LIFETIME, IdleFiles, PooledTransport, open_deadline,
        open_in_parallel,
    };
    use crate::ctap::Transport as _;
    use crate::ctap::hid::PACKET_SIZE;
    use crate::ctap::hidraw::HidrawTransport;

    fn socket_transport() -> (HidrawTransport, UnixStream) {
        let (ours, theirs) = UnixStream::pair().unwrap();
        (
            HidrawTransport::from_file(File::from(OwnedFd::from(ours))),
            theirs,
        )
    }

    fn pooled(path: &str, proven: bool) -> (Box<dyn crate::ctap::Transport + Send>, UnixStream) {
        let (transport, peer) = socket_transport();
        let pooled = PooledTransport::boxed(
            Path::new(path),
            transport,
            Arc::new(AtomicBool::new(proven)),
        );
        (pooled, peer)
    }

    const ITEMS: usize = 3;
    const WAIT_LIMIT: Duration = Duration::from_secs(10);
    const POLL: Duration = Duration::from_millis(1);
    const SHORT_DEADLINE: Duration = Duration::from_secs(2);
    const HANG: Duration = Duration::from_secs(30);

    #[test]
    fn security_keys_are_opened_at_the_same_time() {
        let running = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&running);
        let opened = open_in_parallel(
            (0..ITEMS).collect(),
            Instant::now() + WAIT_LIMIT,
            move |item| {
                let running = &counter;
                running.fetch_add(1, Ordering::SeqCst);
                let started = Instant::now();
                while running.load(Ordering::SeqCst) < ITEMS {
                    if started.elapsed() > WAIT_LIMIT {
                        return None;
                    }
                    std::thread::sleep(POLL);
                }
                (item != 1).then_some(item * 10)
            },
        );
        assert_eq!(opened, vec![0, 20]);
        assert_eq!(running.load(Ordering::SeqCst), ITEMS);
    }

    #[test]
    fn a_security_key_that_does_not_answer_is_left_behind() {
        let started = Instant::now();
        let opened = open_in_parallel(vec![0, 1, 2], started + SHORT_DEADLINE, |item| {
            if item == 1 {
                std::thread::sleep(HANG);
            }
            Some(item)
        });
        assert_eq!(opened, vec![0, 2]);
        assert!(started.elapsed() < HANG);
    }

    #[test]
    fn a_busy_security_key_is_skipped_until_its_thread_ends() {
        let paths = BusyPaths::new();
        let busy = std::path::Path::new("/dev/hidraw7");
        let claim = paths.claim(busy).unwrap();
        assert!(paths.claim(busy).is_none());
        assert!(paths.claim(std::path::Path::new("/dev/hidraw8")).is_some());
        drop(claim);
        assert!(paths.claim(busy).is_some());
    }

    #[test]
    fn an_idle_security_key_is_used_again_until_it_expires() {
        let files = IdleFiles::new();
        let now = Instant::now();
        let first = std::path::Path::new("/dev/hidraw3");
        let second = std::path::Path::new("/dev/hidraw4");
        assert!(files.keep(first.to_path_buf(), 1, now));
        assert!(!files.keep(second.to_path_buf(), 2, now + POLL));
        assert!(!files.keep(first.to_path_buf(), 3, now + POLL));
        assert_eq!(files.take(first, now), Some(3));
        assert_eq!(files.take(first, now), None);
        assert_eq!(files.expire(now), Some(now + POLL + IDLE_LIFETIME));
        assert_eq!(files.take(second, now + POLL + IDLE_LIFETIME), None);
        assert!(!files.keep(second.to_path_buf(), 5, now));
        assert_eq!(files.expire(now + IDLE_LIFETIME), None);
        assert_eq!(files.take(second, now), None);
        assert!(files.keep(second.to_path_buf(), 4, now));
        files.clear();
        assert_eq!(files.take(second, now), None);
    }

    #[test]
    fn a_security_key_that_answered_is_kept_open() {
        let path = "/test/pool/answered";
        let (transport, _peer) = pooled(path, true);
        drop(transport);
        assert!(IDLE_FILES.take(Path::new(path), Instant::now()).is_some());
    }

    #[test]
    fn a_security_key_that_did_not_answer_is_closed() {
        let path = "/test/pool/unproven";
        let (transport, _peer) = pooled(path, false);
        drop(transport);
        assert!(IDLE_FILES.take(Path::new(path), Instant::now()).is_none());
    }

    #[test]
    fn a_security_key_that_failed_is_closed() {
        let path = "/test/pool/failed";
        let (mut transport, peer) = pooled(path, true);
        drop(peer);
        assert!(transport.send(&[0; PACKET_SIZE]).is_err());
        drop(transport);
        assert!(IDLE_FILES.take(Path::new(path), Instant::now()).is_none());
    }

    #[test]
    fn a_panic_while_opening_drops_only_that_security_key() {
        let opened = open_in_parallel(vec![0, 1], Instant::now() + WAIT_LIMIT, |item| {
            assert_ne!(item, 1);
            Some(item)
        });
        assert_eq!(opened, vec![0]);
    }

    #[test]
    fn opening_takes_half_of_the_time_that_remains() {
        let now = Instant::now();
        let ten_seconds = Duration::from_secs(10);
        assert_eq!(open_deadline(now, now + ten_seconds), now + ten_seconds / 2);
        assert_eq!(open_deadline(now + ten_seconds, now), now + ten_seconds);
    }
}
