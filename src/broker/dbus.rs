use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use zbus::{Connection, OwnedVariant, Variant};

use super::kwin::{
    KWIN_SERVICE, SCRIPT_INTERFACE, SCRIPT_PATH_PREFIX, SCRIPTING_INTERFACE, SCRIPTING_PATH,
};

pub const CALL_TIMEOUT: Duration = Duration::from_secs(2);
pub const QUEUE_LENGTH: usize = 16;
pub const STUCK_AFTER: Duration = Duration::from_secs(4);
pub const MAXIMUM_WORKER_THREADS: usize = 5;
pub const ENVIRONMENT_ALLOWLIST: [&str; 12] = [
    "WAYLAND_DISPLAY",
    "DISPLAY",
    "XAUTHORITY",
    "XDG_RUNTIME_DIR",
    "XDG_CURRENT_DESKTOP",
    "XDG_SESSION_TYPE",
    "KDE_FULL_SESSION",
    "KDE_SESSION_VERSION",
    "DBUS_SESSION_BUS_ADDRESS",
    "XDG_DATA_DIRS",
    "XDG_CONFIG_DIRS",
    "LANG",
];
pub const LOCALE_PREFIX: &str = "LC_";
pub const DISPLAY_VARIABLES: [&str; 2] = ["WAYLAND_DISPLAY", "DISPLAY"];
const APPLICATION_NAME: &str = "agent-crabs";
const APPLICATION_ICON: &str = "dialog-password";
const NOTIFICATIONS_SERVICE: &str = "org.freedesktop.Notifications";
const NOTIFICATIONS_PATH: &str = "/org/freedesktop/Notifications";
const SYSTEMD_SERVICE: &str = "org.freedesktop.systemd1";
const SYSTEMD_PATH: &str = "/org/freedesktop/systemd1";
const SYSTEMD_MANAGER: &str = "org.freedesktop.systemd1.Manager";
const PROPERTIES_INTERFACE: &str = "org.freedesktop.DBus.Properties";
const NEW_NOTIFICATION: u32 = 0;
const SERVER_DEFAULT_EXPIRY: i32 = -1;

pub type Environment = Vec<(String, String)>;

enum Request {
    Notify {
        summary: String,
        body: String,
        reply: SyncSender<bool>,
    },
    Environment {
        reply: SyncSender<Option<Environment>>,
    },
    RunScript {
        path: PathBuf,
        plugin: String,
    },
    UnloadScript {
        plugin: String,
    },
}

struct Job {
    deadline: Instant,
    request: Request,
}

pub(super) struct Worker {
    requests: SyncSender<Job>,
    busy_since: Arc<Mutex<Option<Instant>>>,
}

pub struct Bus {
    worker: Mutex<Worker>,
    threads: Arc<AtomicUsize>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

struct Running(Arc<AtomicUsize>);

impl Drop for Running {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(super) fn spawn_worker(threads: &Arc<AtomicUsize>) -> io::Result<Worker> {
    let (requests, receiver) = mpsc::sync_channel(QUEUE_LENGTH);
    let busy_since = Arc::new(Mutex::new(None));
    let busy = Arc::clone(&busy_since);
    threads.fetch_add(1, Ordering::AcqRel);
    let running = Running(Arc::clone(threads));
    thread::Builder::new().name("dbus".into()).spawn(move || {
        let _running = running;
        serve(&receiver, &busy);
    })?;
    Ok(Worker {
        requests,
        busy_since,
    })
}

pub fn is_allowed(name: &str) -> bool {
    ENVIRONMENT_ALLOWLIST.contains(&name)
        || name
            .strip_prefix(LOCALE_PREFIX)
            .is_some_and(|rest| !rest.is_empty())
}

pub fn filter_environment(entries: &[String]) -> Environment {
    let mut environment: Environment = Vec::new();
    for entry in entries {
        let Some((name, value)) = entry.split_once('=') else {
            continue;
        };
        if !is_allowed(name) || value.contains('\0') {
            continue;
        }
        environment.retain(|(existing, _)| existing != name);
        environment.push((name.to_owned(), value.to_owned()));
    }
    environment
}

pub fn has_display(environment: &[(String, String)]) -> bool {
    environment
        .iter()
        .any(|(name, value)| DISPLAY_VARIABLES.contains(&name.as_str()) && !value.is_empty())
}

async fn connect() -> zbus::Result<Connection> {
    zbus::connection::Builder::session()
        .method_timeout(CALL_TIMEOUT)
        .build()
        .await
}

async fn notify(connection: &Connection, summary: &str, body: &str) -> zbus::Result<()> {
    let actions: Vec<&str> = Vec::new();
    let hints: HashMap<&str, Variant<'_>> = HashMap::new();
    connection
        .call_method(
            Some(NOTIFICATIONS_SERVICE),
            NOTIFICATIONS_PATH,
            Some(NOTIFICATIONS_SERVICE),
            "Notify",
            &(
                APPLICATION_NAME,
                NEW_NOTIFICATION,
                APPLICATION_ICON,
                summary,
                body,
                actions,
                hints,
                SERVER_DEFAULT_EXPIRY,
            ),
        )
        .await?;
    Ok(())
}

async fn run_script(connection: &Connection, path: &Path, plugin: &str) -> zbus::Result<()> {
    let path = path
        .to_str()
        .ok_or_else(|| zbus::Error::Failure("the script path is not UTF-8".into()))?;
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
        return Err(zbus::Error::Failure("KWin did not load the script".into()));
    }
    connection
        .call_method(
            Some(KWIN_SERVICE),
            format!("{SCRIPT_PATH_PREFIX}{id}").as_str(),
            Some(SCRIPT_INTERFACE),
            "run",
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

async fn manager_environment(connection: &Connection) -> zbus::Result<Environment> {
    let reply = connection
        .call_method(
            Some(SYSTEMD_SERVICE),
            SYSTEMD_PATH,
            Some(PROPERTIES_INTERFACE),
            "Get",
            &(SYSTEMD_MANAGER, "Environment"),
        )
        .await?;
    let value: OwnedVariant = reply.body().deserialize()?;
    let entries: Vec<String> = value.try_into()?;
    Ok(filter_environment(&entries))
}

fn serve(jobs: &Receiver<Job>, busy_since: &Mutex<Option<Instant>>) {
    let mut connection: Option<Connection> = None;
    for job in jobs {
        if Instant::now() >= job.deadline {
            continue;
        }
        let request = job.request;
        *lock(busy_since) = Some(Instant::now());
        zbus::block_on(async {
            if connection.is_none() {
                connection = connect().await.ok();
            }
            let Some(current) = &connection else {
                match request {
                    Request::Notify { reply, .. } => {
                        let _ = reply.try_send(false);
                    }
                    Request::Environment { reply } => {
                        let _ = reply.try_send(None);
                    }
                    Request::RunScript { .. } | Request::UnloadScript { .. } => {}
                }
                return;
            };
            let failed = match request {
                Request::Notify {
                    summary,
                    body,
                    reply,
                } => {
                    let result = notify(current, &summary, &body).await;
                    let failed = matches!(&result, Err(error) if is_connection_error(error));
                    let _ = reply.try_send(result.is_ok());
                    failed
                }
                Request::Environment { reply } => {
                    let result = manager_environment(current).await;
                    let failed = matches!(&result, Err(error) if is_connection_error(error));
                    let _ = reply.try_send(result.ok());
                    failed
                }
                Request::RunScript { path, plugin } => {
                    let result = run_script(current, &path, &plugin).await;
                    matches!(&result, Err(error) if is_connection_error(error))
                }
                Request::UnloadScript { plugin } => {
                    let result = unload_script(current, &plugin).await;
                    matches!(&result, Err(error) if is_connection_error(error))
                }
            };
            if failed {
                connection = None;
            }
        });
        *lock(busy_since) = None;
    }
}

const fn is_connection_error(error: &zbus::Error) -> bool {
    matches!(error, zbus::Error::InputOutput(_))
}

impl Bus {
    pub fn start() -> io::Result<Self> {
        let threads = Arc::new(AtomicUsize::new(0));
        Ok(Self {
            worker: Mutex::new(spawn_worker(&threads)?),
            threads,
        })
    }

    fn tell(&self, request: Request) {
        let job = Job {
            deadline: Instant::now() + CALL_TIMEOUT,
            request,
        };
        let _ = lock(&self.worker).requests.try_send(job);
    }

    pub fn run_script(&self, path: &Path, plugin: &str) {
        self.tell(Request::RunScript {
            path: path.to_owned(),
            plugin: plugin.to_owned(),
        });
    }

    pub fn unload_script(&self, plugin: &str) {
        self.tell(Request::UnloadScript {
            plugin: plugin.to_owned(),
        });
    }

    fn ask<T>(&self, request: impl FnOnce(SyncSender<T>) -> Request) -> Option<T> {
        let (reply, answer) = mpsc::sync_channel(1);
        let job = Job {
            deadline: Instant::now() + CALL_TIMEOUT,
            request: request(reply),
        };
        let sent = lock(&self.worker).requests.try_send(job).is_ok();
        let result = if sent {
            answer.recv_timeout(CALL_TIMEOUT).ok()
        } else {
            None
        };
        if result.is_none() {
            self.replace_stuck_worker();
        }
        result
    }

    fn replace_stuck_worker(&self) {
        let mut worker = lock(&self.worker);
        let stuck = lock(&worker.busy_since).is_some_and(|since| since.elapsed() >= STUCK_AFTER);
        if !stuck || self.threads.load(Ordering::Acquire) >= MAXIMUM_WORKER_THREADS {
            return;
        }
        if let Ok(fresh) = spawn_worker(&self.threads) {
            *worker = fresh;
        }
    }

    pub fn notify(&self, summary: &str, body: &str) -> bool {
        self.ask(|reply| Request::Notify {
            summary: summary.to_owned(),
            body: body.to_owned(),
            reply,
        })
        .unwrap_or(false)
    }

    pub fn graphical_environment(&self) -> Option<Environment> {
        self.ask(|reply| Request::Environment { reply }).flatten()
    }
}
