use std::collections::BTreeSet;
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use super::log;
use crate::ctap::CtapError;
use crate::ctap::hidraw::{self, HidrawTransport};
use crate::ctap::select::Hotplug;
use crate::ctap::{Device, Info, Transport, get_info};

pub(crate) type AnyTransport = Box<dyn Transport + Send>;

const OPEN_SHARE_DIVISOR: u32 = 2;
const QUEUED_NOTICE_DELAY: Duration = Duration::from_secs(1);

static BUSY_PATHS: BusyPaths = BusyPaths::new();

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
        open_in_parallel(claimed, deadline, move |(entry, _busy)| {
            HidrawTransport::open(&entry.path)
                .map_err(CtapError::Io)
                .and_then(|transport| open_candidate(entry.name, Box::new(transport), deadline))
                .inspect_err(|error| {
                    log::info(format_args!(
                        "the security key {} isn't usable: {error}",
                        entry.path.display()
                    ));
                })
                .ok()
        })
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
    jobs: Sender<Job>,
}

impl FidoManager {
    pub fn start() -> io::Result<Self> {
        let (jobs, receiver) = mpsc::channel::<Job>();
        thread::Builder::new().name("fido".into()).spawn(move || {
            while let Ok(job) = receiver.recv() {
                if catch_unwind(AssertUnwindSafe(job)).is_err() {
                    log::error(format_args!("a security key operation failed unexpectedly"));
                }
            }
        })?;
        Ok(Self { jobs })
    }

    pub fn run<R: Send + 'static>(
        &self,
        budget: Duration,
        queued: impl FnOnce(),
        work: impl FnOnce(Instant) -> R + Send + 'static,
    ) -> Option<R> {
        let latest_start = Instant::now().checked_add(budget)?;
        let latest_end = latest_start.checked_add(budget)?;
        let started = Arc::new(AtomicBool::new(false));
        let job_started = Arc::clone(&started);
        let (sender, receiver) = mpsc::sync_channel(1);
        let job: Job = Box::new(move || {
            let now = Instant::now();
            if now >= latest_start {
                return;
            }
            job_started.store(true, Ordering::Release);
            let _ = sender.send(work(now + budget));
        });
        self.jobs.send(job).ok()?;
        match receiver.recv_timeout(QUEUED_NOTICE_DELAY.min(budget)) {
            Ok(result) => return Some(result),
            Err(RecvTimeoutError::Disconnected) => return None,
            Err(RecvTimeoutError::Timeout) => {}
        }
        if !started.load(Ordering::Acquire) {
            queued();
        }
        receiver
            .recv_timeout(latest_end.saturating_duration_since(Instant::now()))
            .ok()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use super::{BusyPaths, FidoManager, open_deadline, open_in_parallel};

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
    fn a_panic_while_opening_drops_only_that_security_key() {
        let opened = open_in_parallel(vec![0, 1], Instant::now() + WAIT_LIMIT, |item| {
            assert_ne!(item, 1);
            Some(item)
        });
        assert_eq!(opened, vec![0]);
    }

    const BUDGET: Duration = Duration::from_secs(3);
    const HOLD: Duration = Duration::from_secs(2);

    fn hold_the_thread(manager: &Arc<FidoManager>, hold: Duration) -> std::thread::JoinHandle<()> {
        let manager = Arc::clone(manager);
        let (started, running) = std::sync::mpsc::channel();
        let holder = std::thread::spawn(move || {
            manager.run(
                WAIT_LIMIT,
                || {},
                move |_| {
                    started.send(()).unwrap();
                    std::thread::sleep(hold);
                },
            );
        });
        running.recv().unwrap();
        holder
    }

    #[test]
    fn a_queued_request_gets_its_whole_time_after_it_starts() {
        let manager = Arc::new(FidoManager::start().unwrap());
        let holder = hold_the_thread(&manager, HOLD);
        let queued = AtomicUsize::new(0);
        let submitted = Instant::now();
        let deadline = manager
            .run(
                BUDGET,
                || {
                    queued.fetch_add(1, Ordering::SeqCst);
                },
                |deadline| deadline,
            )
            .unwrap();
        holder.join().unwrap();
        assert_eq!(queued.load(Ordering::SeqCst), 1);
        assert!(deadline > submitted + BUDGET + HOLD / 2);
    }

    #[test]
    fn a_request_that_waits_longer_than_its_time_is_dropped() {
        let manager = Arc::new(FidoManager::start().unwrap());
        let holder = hold_the_thread(&manager, BUDGET + HOLD);
        let ran = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&ran);
        let started = Instant::now();
        let result = manager.run(
            HOLD,
            || {},
            move |_| {
                counter.fetch_add(1, Ordering::SeqCst);
            },
        );
        assert!(result.is_none());
        assert!(started.elapsed() < BUDGET + HOLD);
        holder.join().unwrap();
        assert_eq!(manager.run(BUDGET, || {}, |_| ()), Some(()));
        assert_eq!(ran.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_request_that_starts_at_once_is_not_reported_as_queued() {
        let manager = FidoManager::start().unwrap();
        let queued = AtomicUsize::new(0);
        let result = manager.run(
            BUDGET,
            || {
                queued.fetch_add(1, Ordering::SeqCst);
            },
            |_| 7,
        );
        assert_eq!(result, Some(7));
        assert_eq!(queued.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn opening_takes_half_of_the_time_that_remains() {
        let now = Instant::now();
        let ten_seconds = Duration::from_secs(10);
        assert_eq!(open_deadline(now, now + ten_seconds), now + ten_seconds / 2);
        assert_eq!(open_deadline(now + ten_seconds, now), now + ten_seconds);
    }
}
