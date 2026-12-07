pub mod activation;
pub mod configured;
pub mod destination;
pub(crate) mod enroll;
pub(crate) mod fido;
pub mod keys;
pub mod lock;
pub mod manage;
pub mod peer;
pub mod salt;
pub mod server;
pub mod session;
pub mod signer;
pub mod ticket;
pub(crate) mod workers;

#[cfg(test)]
mod signer_tests;
#[cfg(test)]
mod tests;

pub(crate) use crate::log;
use std::env;
use std::ffi::OsStr;
use std::fmt;
use std::io;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use clap::builder::{PossibleValuesParser, RangedU64ValueParser, TypedValueParser as _};
use clap::{Args, ValueHint};
use rustix::process::{DumpableBehavior, set_dumpable_behavior};

use crate::keyfile::SaltSecret;
use crate::keyring::TicketStore;
use crate::manage::SaltOrigin;
use crate::prompt::BrokerRegistry;
use crate::storage::end_with_period;
use activation::{ActivationError, Listeners};
use fido::{FidoManager, HidrawSource};
use log::Level;
use manage::Management;
use peer::socket_owner;
use salt::{SaltCell, SaltSource};
use server::Daemon;
use signer::{FidoSigner, SignerConfig};
use ticket::{ProcTerminals, TicketOptions, Tickets};

pub(crate) const STATE_DIRECTORY_VARIABLE: &str = "STATE_DIRECTORY";
pub(crate) const CREDENTIALS_DIRECTORY_VARIABLE: &str = "CREDENTIALS_DIRECTORY";
const PATH_LIST_SEPARATOR: u8 = b':';

pub(crate) const MAXIMUM_WAIT_SECONDS: u64 = 3600;
const LOG_LEVELS: [&str; 5] = ["error", "warning", "notice", "info", "debug"];

fn log_level(name: &str) -> Result<Level, String> {
    Level::from_name(name).ok_or_else(|| format!("\"{name}\" isn't a log level."))
}

fn seconds() -> RangedU64ValueParser<u64> {
    RangedU64ValueParser::<u64>::new().range(0..=MAXIMUM_WAIT_SECONDS)
}

fn positive_seconds() -> RangedU64ValueParser<u64> {
    RangedU64ValueParser::<u64>::new().range(1..=MAXIMUM_WAIT_SECONDS)
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct DaemonOptions {
    #[arg(long, value_name = "path", value_hint = ValueHint::FilePath, help = "Listen for agent connections on this socket.")]
    pub(crate) agent_socket: Option<PathBuf>,
    #[arg(long, value_name = "path", value_hint = ValueHint::FilePath, help = "Listen for the prompt service on this socket.")]
    pub(crate) prompt_socket: Option<PathBuf>,
    #[arg(long, value_name = "path", value_hint = ValueHint::DirPath, help = "Store keys and the salt secret in this directory.")]
    pub(crate) state_directory: Option<PathBuf>,
    #[arg(long, value_name = "seconds", value_parser = positive_seconds(), help = "Wait this number of seconds for a touch.")]
    pub(crate) touch_timeout: Option<u64>,
    #[arg(
        long,
        value_name = "seconds",
        value_parser = seconds(),
        help = "Wait this number of seconds for a security key to connect."
    )]
    pub(crate) device_wait: Option<u64>,
    #[command(flatten)]
    pub tickets: TicketOptions,
    #[arg(
        long,
        value_name = "level",
        value_parser = PossibleValuesParser::new(LOG_LEVELS).try_map(|name| log_level(&name)),
        help = "Log only messages of this level or of a higher level."
    )]
    pub(crate) log_level: Option<Level>,
}

impl DaemonOptions {
    pub(crate) fn signer_config(&self) -> SignerConfig {
        let defaults = SignerConfig::default();
        SignerConfig {
            touch_timeout: self
                .touch_timeout
                .map_or(defaults.touch_timeout, Duration::from_secs),
            device_wait: self
                .device_wait
                .map_or(defaults.device_wait, Duration::from_secs),
            ..defaults
        }
    }
}

#[derive(Debug)]
pub struct DaemonError(String);

impl fmt::Display for DaemonError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for DaemonError {}

impl From<ActivationError> for DaemonError {
    fn from(error: ActivationError) -> Self {
        Self(error.to_string())
    }
}

fn failed(context: &str) -> impl FnOnce(io::Error) -> DaemonError + '_ {
    move |error| DaemonError(format!("{context}: {}.", crate::storage::reason(&error)))
}

pub(crate) fn first_path(list: &OsStr) -> Option<PathBuf> {
    list.as_bytes()
        .split(|&byte| byte == PATH_LIST_SEPARATOR)
        .next()
        .filter(|path| !path.is_empty())
        .map(|path| PathBuf::from(OsStr::from_bytes(path)))
}

fn listeners(options: &DaemonOptions) -> Result<Listeners, DaemonError> {
    match (&options.agent_socket, &options.prompt_socket) {
        (Some(agent), Some(prompt)) => {
            activation::bind(agent, prompt).map_err(failed("Can't create the sockets"))
        }
        (None, None) => Ok(activation::from_environment()?),
        _ => Err(DaemonError(
            "Specify both --agent-socket and --prompt-socket, or neither.".into(),
        )),
    }
}

fn state_directory(options: &DaemonOptions) -> Result<PathBuf, DaemonError> {
    options
        .state_directory
        .clone()
        .or_else(|| env::var_os(STATE_DIRECTORY_VARIABLE).and_then(|list| first_path(&list)))
        .ok_or_else(|| {
            DaemonError(format!(
                "Specify --state-directory or set {STATE_DIRECTORY_VARIABLE}."
            ))
        })
}

fn owner(listeners: &Listeners) -> Result<u32, DaemonError> {
    let agent = socket_owner(&listeners.agent)
        .map_err(failed("Can't find the owner of the agent socket"))?;
    let prompt = socket_owner(&listeners.prompt)
        .map_err(failed("Can't find the owner of the prompt socket"))?;
    if agent != prompt {
        return Err(DaemonError(
            "The agent socket and the prompt socket have different owners.".into(),
        ));
    }
    Ok(agent)
}

fn start_tickets(options: &TicketOptions) -> Result<Option<Arc<Tickets>>, DaemonError> {
    let Some(policy) = options
        .policy()
        .map_err(|error| DaemonError(error.to_string()))?
    else {
        return Ok(None);
    };
    let store = TicketStore::open().map_err(|error| {
        DaemonError(format!(
            "Can't open the ticket store: {}",
            end_with_period(&error.to_string())
        ))
    })?;
    let tickets = Tickets::start(policy, store, Box::new(ProcTerminals))
        .map_err(failed("Can't start the ticket thread"))?;
    Ok(Some(Arc::new(tickets)))
}

const fn salt_origin(source: SaltSource) -> SaltOrigin {
    match source {
        SaltSource::Declared => SaltOrigin::Declared,
        SaltSource::Stored => SaltOrigin::Stored,
        SaltSource::Generated => SaltOrigin::Generated,
    }
}

fn report_salt_source(source: SaltSource, state: &Path) {
    match source {
        SaltSource::Generated => log::warning(format_args!(
            "created a new salt secret in {}. Export it and store a backup",
            state.display()
        )),
        SaltSource::Declared => log::info(format_args!("uses the declared salt secret")),
        SaltSource::Stored => log::info(format_args!("uses the stored salt secret")),
    }
}

pub fn run(options: &DaemonOptions) -> Result<(), DaemonError> {
    set_dumpable_behavior(DumpableBehavior::NotDumpable)
        .map_err(|error| failed("Can't disable core dumps")(error.into()))?;
    if let Some(level) = options.log_level {
        log::set_level(level);
    }
    let tickets = start_tickets(&options.tickets)?;
    let listeners = listeners(options)?;
    let owner = owner(&listeners)?;
    let state = state_directory(options)?;
    let credentials = env::var_os(CREDENTIALS_DIRECTORY_VARIABLE).map(PathBuf::from);
    let has_keys = credentials.as_deref().is_some_and(keys::has_declared_keys)
        || keys::has_stored_keys(&state);
    let opened = salt::open(credentials.as_deref(), &state, !has_keys)
        .map_err(failed("Can't use the salt secret"))?;
    let (salt_secret, origin) = if let Some((secret, source)) = opened {
        report_salt_source(source, &state);
        (Some(secret), salt_origin(source))
    } else {
        log::error(format_args!("{}", keys::MISSING_SALT_SECRET));
        (None, SaltOrigin::Missing)
    };
    let salt_id = salt_secret.as_ref().map(SaltSecret::id);
    let (keys, problems) = keys::load_with(credentials.as_deref(), &state, salt_id.as_ref());
    for problem in &problems {
        log::warning(format_args!("{problem}"));
    }
    let salt = Arc::new(SaltCell::new(salt_secret));
    log::notice(format_args!(
        "started for uid {owner}; keys: {}",
        keys.keys().len()
    ));
    let registry = BrokerRegistry::new();
    let manager = FidoManager::start().map_err(failed("Can't start the security key thread"))?;
    let mut signer = FidoSigner::with_salt(
        manager,
        Arc::new(HidrawSource),
        Arc::clone(&registry),
        Arc::clone(&salt),
        options.signer_config(),
    );
    if let Some(tickets) = tickets {
        signer.set_tickets(tickets);
    }
    let daemon = Daemon::managed(
        owner,
        registry,
        Box::new(signer),
        Management::new(state, credentials, salt, origin, keys, problems),
    );
    daemon
        .run(listeners)
        .map_err(failed("Can't start the agent"))
}
