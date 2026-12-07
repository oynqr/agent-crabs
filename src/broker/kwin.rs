use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use super::dbus::Bus;
pub(crate) use super::dbus::ScriptJob;

pub(crate) const PLUGIN_PREFIX: &str = "agent-crabs-activate";
pub(crate) const RUNTIME_DIRECTORY_VARIABLE: &str = "RUNTIME_DIRECTORY";
pub(crate) const USER_RUNTIME_VARIABLE: &str = "XDG_RUNTIME_DIR";
pub(crate) const OWN_DIRECTORY: &str = "agent-crabs-prompt";
const PID_PLACEHOLDER: &str = "PROMPT_WINDOW_PID";
const PRIVATE_DIRECTORY_MODE: u32 = 0o700;
const PRIVATE_FILE_MODE: u32 = 0o600;

pub(crate) const ACTIVATION_SCRIPT: &str = "const target = PROMPT_WINDOW_PID;
function activate(window) {
    if (window.pid !== target) {
        return false;
    }
    workspace.activeWindow = window;
    return true;
}
function added(window) {
    if (activate(window)) {
        workspace.windowAdded.disconnect(added);
    }
}
if (!workspace.windowList().some(activate)) {
    workspace.windowAdded.connect(added);
}
";

pub(crate) fn activation_script(pid: u32) -> String {
    ACTIVATION_SCRIPT.replace(PID_PLACEHOLDER, &pid.to_string())
}

pub(crate) trait Activator: Send + Sync {
    fn activate(&self, pid: u32) -> Option<Box<dyn Send>>;
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct NoActivator;

impl Activator for NoActivator {
    fn activate(&self, _: u32) -> Option<Box<dyn Send>> {
        None
    }
}

pub(crate) struct ScriptFile {
    pub path: PathBuf,
    pub(crate) plugin: String,
}

impl ScriptFile {
    pub fn write(directory: &Path, pid: u32, sequence: u64) -> io::Result<Self> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(PRIVATE_DIRECTORY_MODE)
            .create(directory)?;
        let plugin = format!("{PLUGIN_PREFIX}-{}-{pid}-{sequence}", std::process::id());
        let path = directory.join(format!("{plugin}.js"));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(PRIVATE_FILE_MODE)
            .open(&path)?;
        let written = Self { path, plugin };
        file.write_all(activation_script(pid).as_bytes())?;
        Ok(written)
    }
}

impl Drop for ScriptFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

pub(crate) fn script_directory() -> Option<PathBuf> {
    std::env::var_os(RUNTIME_DIRECTORY_VARIABLE)
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os(USER_RUNTIME_VARIABLE)
                .map(|runtime| PathBuf::from(runtime).join(OWN_DIRECTORY))
        })
        .filter(|directory| directory.is_absolute())
}

type Queue = Arc<dyn Fn(ScriptJob) + Send + Sync>;

pub(crate) struct KwinActivator {
    queue: Queue,
    directory: PathBuf,
    sequence: AtomicU64,
}

impl KwinActivator {
    pub fn new(directory: PathBuf, bus: Arc<Bus>) -> Self {
        Self::with_queue_function(directory, Arc::new(move |job| bus.script(job)))
    }

    #[cfg(test)]
    pub(crate) fn with_queue(directory: PathBuf, jobs: std::sync::mpsc::Sender<ScriptJob>) -> Self {
        let jobs = std::sync::Mutex::new(jobs);
        Self::with_queue_function(
            directory,
            Arc::new(move |job| {
                let _ = jobs
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .send(job);
            }),
        )
    }

    fn with_queue_function(directory: PathBuf, queue: Queue) -> Self {
        Self {
            queue,
            directory,
            sequence: AtomicU64::new(0),
        }
    }
}

struct Loaded {
    queue: Queue,
    script: ScriptFile,
}

impl Drop for Loaded {
    fn drop(&mut self) {
        (self.queue)(ScriptJob::Unload {
            plugin: self.script.plugin.clone(),
        });
    }
}

impl Activator for KwinActivator {
    fn activate(&self, pid: u32) -> Option<Box<dyn Send>> {
        let sequence = self.sequence.fetch_add(1, Ordering::Relaxed);
        let script = ScriptFile::write(&self.directory, pid, sequence).ok()?;
        (self.queue)(ScriptJob::Run {
            path: script.path.clone(),
            plugin: script.plugin.clone(),
        });
        Some(Box::new(Loaded {
            queue: Arc::clone(&self.queue),
            script,
        }))
    }
}
