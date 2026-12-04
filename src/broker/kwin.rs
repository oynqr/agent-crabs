use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use super::dbus::Bus;

pub const KWIN_SERVICE: &str = "org.kde.KWin";
pub const SCRIPTING_PATH: &str = "/Scripting";
pub const SCRIPTING_INTERFACE: &str = "org.kde.kwin.Scripting";
pub const SCRIPT_PATH_PREFIX: &str = "/Scripting/Script";
pub const SCRIPT_INTERFACE: &str = "org.kde.kwin.Script";
pub const PLUGIN_PREFIX: &str = "agent-crabs-activate";
pub const RUNTIME_DIRECTORY_VARIABLE: &str = "RUNTIME_DIRECTORY";
pub const USER_RUNTIME_VARIABLE: &str = "XDG_RUNTIME_DIR";
pub const OWN_DIRECTORY: &str = "agent-crabs-prompt";
const PID_PLACEHOLDER: &str = "PROMPT_WINDOW_PID";
const PRIVATE_DIRECTORY_MODE: u32 = 0o700;
const PRIVATE_FILE_MODE: u32 = 0o600;

pub const ACTIVATION_SCRIPT: &str = "const target = PROMPT_WINDOW_PID;
function activate(window) {
    if (window.pid !== target) {
        return false;
    }
    workspace.activeWindow = window;
    return true;
}
if (!workspace.windowList().some(activate)) {
    workspace.windowAdded.connect(activate);
}
";

pub fn activation_script(pid: u32) -> String {
    ACTIVATION_SCRIPT.replace(PID_PLACEHOLDER, &pid.to_string())
}

pub trait Activator: Send + Sync {
    fn activate(&self, pid: u32) -> Option<Box<dyn Send>>;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct NoActivator;

impl Activator for NoActivator {
    fn activate(&self, _: u32) -> Option<Box<dyn Send>> {
        None
    }
}

pub struct ScriptFile {
    pub path: PathBuf,
    pub plugin: String,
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

pub fn script_directory() -> Option<PathBuf> {
    std::env::var_os(RUNTIME_DIRECTORY_VARIABLE)
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os(USER_RUNTIME_VARIABLE)
                .map(|runtime| PathBuf::from(runtime).join(OWN_DIRECTORY))
        })
        .filter(|directory| directory.is_absolute())
}

pub struct KwinActivator {
    bus: Arc<Bus>,
    directory: PathBuf,
    sequence: AtomicU64,
}

impl KwinActivator {
    pub const fn new(bus: Arc<Bus>, directory: PathBuf) -> Self {
        Self {
            bus,
            directory,
            sequence: AtomicU64::new(0),
        }
    }
}

struct Loaded {
    bus: Arc<Bus>,
    script: ScriptFile,
}

impl Drop for Loaded {
    fn drop(&mut self) {
        self.bus.unload_script(&self.script.plugin);
    }
}

impl Activator for KwinActivator {
    fn activate(&self, pid: u32) -> Option<Box<dyn Send>> {
        let sequence = self.sequence.fetch_add(1, Ordering::Relaxed);
        let script = ScriptFile::write(&self.directory, pid, sequence).ok()?;
        self.bus.run_script(&script.path, &script.plugin);
        Some(Box::new(Loaded {
            bus: Arc::clone(&self.bus),
            script,
        }))
    }
}
