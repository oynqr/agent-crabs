use std::collections::HashMap;
use std::io;
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::thread;
use std::time::Duration;

use zbus::{Connection, OwnedVariant, Variant};

pub const CALL_TIMEOUT: Duration = Duration::from_secs(2);
pub const QUEUE_LENGTH: usize = 16;
pub const ENVIRONMENT_ALLOWLIST: [&str; 11] = [
    "WAYLAND_DISPLAY",
    "DISPLAY",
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
}

pub struct Bus {
    requests: SyncSender<Request>,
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

fn serve(requests: &Receiver<Request>) {
    let mut connection: Option<Connection> = None;
    for request in requests {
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
            };
            if failed {
                connection = None;
            }
        });
    }
}

const fn is_connection_error(error: &zbus::Error) -> bool {
    matches!(error, zbus::Error::InputOutput(_))
}

impl Bus {
    pub fn start() -> io::Result<Self> {
        let (requests, receiver) = mpsc::sync_channel(QUEUE_LENGTH);
        thread::Builder::new()
            .name("dbus".into())
            .spawn(move || serve(&receiver))?;
        Ok(Self { requests })
    }

    fn ask<T>(&self, request: impl FnOnce(SyncSender<T>) -> Request) -> Option<T> {
        let (reply, answer) = mpsc::sync_channel(1);
        match self.requests.try_send(request(reply)) {
            Ok(()) => answer.recv_timeout(CALL_TIMEOUT).ok(),
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => None,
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
