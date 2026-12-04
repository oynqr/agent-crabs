use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::sync::mpsc::{self, Sender};
use std::thread;
use std::time::{Duration, Instant};

use super::log;
use crate::ctap::hidraw::{self, HidrawTransport};
use crate::ctap::select::Hotplug;
use crate::ctap::{Device, Info, Transport, get_info};

pub type AnyTransport = Box<dyn Transport + Send>;

pub struct Candidate {
    pub label: String,
    pub device: Device<AnyTransport>,
    pub info: Info,
}

pub trait DeviceSource: Send + Sync {
    fn open(&self, deadline: Instant) -> Vec<Candidate>;

    fn hotplug(&self) -> Option<Hotplug> {
        None
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct HidrawSource;

pub fn open_candidate(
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

impl DeviceSource for HidrawSource {
    fn open(&self, deadline: Instant) -> Vec<Candidate> {
        let entries = match hidraw::enumerate() {
            Ok(entries) => entries,
            Err(error) => {
                log::warning(format_args!("the security keys cannot be listed: {error}"));
                return Vec::new();
            }
        };
        let mut candidates = Vec::with_capacity(entries.len());
        for entry in entries {
            let opened = HidrawTransport::open(&entry.path)
                .map_err(crate::ctap::CtapError::Io)
                .and_then(|transport| {
                    open_candidate(entry.name.clone(), Box::new(transport), deadline)
                });
            match opened {
                Ok(candidate) => candidates.push(candidate),
                Err(error) => log::info(format_args!(
                    "the security key {} is not usable: {error}",
                    entry.path.display()
                )),
            }
        }
        candidates
    }

    fn hotplug(&self) -> Option<Hotplug> {
        Hotplug::new(Path::new(hidraw::DEVICE_DIRECTORY))
            .inspect_err(|error| {
                log::warning(format_args!(
                    "new security keys cannot be detected: {error}"
                ));
            })
            .ok()
    }
}

type Job = Box<dyn FnOnce() + Send>;

pub struct FidoManager {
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
