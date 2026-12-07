use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::thread;

use zbus::Connection;

use super::dbus::{CALL_TIMEOUT, connect, is_connection_error};

pub(crate) const KWIN_SERVICE: &str = "org.kde.KWin";
pub(crate) const SCRIPTING_PATH: &str = "/Scripting";
pub(crate) const SCRIPTING_INTERFACE: &str = "org.kde.kwin.Scripting";
pub(crate) const PLUGIN_PREFIX: &str = "agent-crabs-activate";
pub(crate) const RUNTIME_DIRECTORY_VARIABLE: &str = "RUNTIME_DIRECTORY";
pub(crate) const USER_RUNTIME_VARIABLE: &str = "XDG_RUNTIME_DIR";
pub(crate) const OWN_DIRECTORY: &str = "agent-crabs-prompt";
const PID_PLACEHOLDER: &str = "PROMPT_WINDOW_PID";
const PRIVATE_DIRECTORY_MODE: u32 = 0o700;
const PRIVATE_FILE_MODE: u32 = 0o600;
const UNLOAD_ATTEMPTS: usize = 2;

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ScriptJob {
    Run { path: PathBuf, plugin: String },
    Unload { plugin: String },
}

async fn run_script(connection: &Connection, path: &Path, plugin: &str) -> zbus::Result<()> {
    let path = path
        .to_str()
        .ok_or_else(|| zbus::Error::Failure("the script path isn't UTF-8".into()))?;
    let reply = connection
        .call_method(
            Some(KWIN_SERVICE),
            SCRIPTING_PATH,
            Some(SCRIPTING_INTERFACE),
            "loadScript",
            &(path, plugin),
        )
        .await?;
    let id: i32 = reply.body().deserialize()?;
    if id < 0 {
        return Err(zbus::Error::Failure("KWin didn't load the script".into()));
    }
    connection
        .call_method(
            Some(KWIN_SERVICE),
            SCRIPTING_PATH,
            Some(SCRIPTING_INTERFACE),
            "start",
            &(),
        )
        .await?;
    Ok(())
}

async fn unload_script(connection: &Connection, plugin: &str) -> zbus::Result<()> {
    connection
        .call_method(
            Some(KWIN_SERVICE),
            SCRIPTING_PATH,
            Some(SCRIPTING_INTERFACE),
            "unloadScript",
            &(plugin,),
        )
        .await?;
    Ok(())
}

#[derive(Default)]
struct Link {
    connection: Option<Connection>,
    pending: Option<Receiver<zbus::Result<Connection>>>,
}

impl Link {
    fn current(&mut self) -> Option<&Connection> {
        if self.connection.is_none() {
            let pending = match self.pending.take() {
                Some(pending) => pending,
                None => start_connect()?,
            };
            match pending.recv_timeout(CALL_TIMEOUT) {
                Ok(result) => self.connection = result.ok(),
                Err(RecvTimeoutError::Timeout) => self.pending = Some(pending),
                Err(RecvTimeoutError::Disconnected) => {}
            }
        }
        self.connection.as_ref()
    }

    fn perform(&mut self, job: &ScriptJob) -> bool {
        let Some(current) = self.current() else {
            return false;
        };
        let result = zbus::block_on(async {
            match job {
                ScriptJob::Run { path, plugin } => run_script(current, path, plugin).await,
                ScriptJob::Unload { plugin } => unload_script(current, plugin).await,
            }
        });
        if matches!(&result, Err(error) if is_connection_error(error)) {
            self.connection = None;
            return false;
        }
        true
    }
}

fn start_connect() -> Option<Receiver<zbus::Result<Connection>>> {
    let (result, pending) = mpsc::sync_channel(1);
    thread::Builder::new()
        .name("kwin-connect".into())
        .spawn(move || {
            let _ = result.send(zbus::block_on(connect()));
        })
        .ok()?;
    Some(pending)
}

fn serve(jobs: &Receiver<ScriptJob>) {
    let mut link = Link::default();
    for job in jobs {
        let attempts = match job {
            ScriptJob::Run { .. } => 1,
            ScriptJob::Unload { .. } => UNLOAD_ATTEMPTS,
        };
        for _ in 0..attempts {
            if link.perform(&job) {
                break;
            }
        }
    }
}

pub(crate) struct KwinActivator {
    jobs: Sender<ScriptJob>,
    directory: PathBuf,
    sequence: AtomicU64,
}

impl KwinActivator {
    pub fn start(directory: PathBuf) -> io::Result<Self> {
        let (jobs, receiver) = mpsc::channel();
        thread::Builder::new()
            .name("kwin".into())
            .spawn(move || serve(&receiver))?;
        Ok(Self::with_queue(directory, jobs))
    }

    pub(crate) const fn with_queue(directory: PathBuf, jobs: Sender<ScriptJob>) -> Self {
        Self {
            jobs,
            directory,
            sequence: AtomicU64::new(0),
        }
    }
}

struct Loaded {
    jobs: Sender<ScriptJob>,
    script: ScriptFile,
}

impl Drop for Loaded {
    fn drop(&mut self) {
        let _ = self.jobs.send(ScriptJob::Unload {
            plugin: self.script.plugin.clone(),
        });
    }
}

impl Activator for KwinActivator {
    fn activate(&self, pid: u32) -> Option<Box<dyn Send>> {
        let sequence = self.sequence.fetch_add(1, Ordering::Relaxed);
        let script = ScriptFile::write(&self.directory, pid, sequence).ok()?;
        self.jobs
            .send(ScriptJob::Run {
                path: script.path.clone(),
                plugin: script.plugin.clone(),
            })
            .ok()?;
        Some(Box::new(Loaded {
            jobs: self.jobs.clone(),
            script,
        }))
    }
}
