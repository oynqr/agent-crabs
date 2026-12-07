use std::ffi::OsString;
use std::io::{self, Read as _};
use std::path::PathBuf;
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use zeroize::Zeroizing;

use super::dbus::{Bus, Environment, has_display};
use super::kwin::Activator;
use super::present::{Window, input_timeout};
use crate::prompt::frame::{MAXIMUM_FRAME_LENGTH, read_frame, write_frame};
use crate::prompt::protocol::{
    Answer, BrokerMessage, PROTOCOL_VERSION, Prompt, WindowRequest, WindowText,
};

pub(crate) const WINDOW_TIMEOUT: Duration = Duration::from_secs(300);
pub(crate) const ENVIRONMENT_REUSE: Duration = Duration::from_secs(1);
pub(crate) const POLL_SLICE: Duration = Duration::from_millis(100);
pub(crate) const WINDOW_COMMAND: &str = "prompt-window";
pub(crate) const ANSWER_GRACE: Duration = Duration::from_millis(200);
pub(crate) const CACHE_VARIABLE: &str = "XDG_CACHE_HOME";
pub(crate) const CACHE_DIRECTORY_VARIABLE: &str = "CACHE_DIRECTORY";
pub(crate) const OWN_VARIABLES: [&str; 2] = ["HOME", "XDG_CONFIG_HOME"];
pub(crate) const PLUGIN_PATH_VARIABLE: &str = "QT_PLUGIN_PATH";
pub const QT_PLUGIN_PATH: &str = env!("AGENT_CRABS_QT_PLUGIN_PATH");
pub(crate) const CONTROLS_STYLE_VARIABLE: &str = "QT_QUICK_CONTROLS_STYLE";
pub(crate) const CONTROLS_STYLE: &str = "org.kde.desktop";
pub(crate) const QUICK_BACKEND_VARIABLE: &str = "QT_QUICK_BACKEND";
pub(crate) const QUICK_BACKEND: &str = "software";
pub(crate) const FRAME_CALLBACK_TIMEOUT_VARIABLE: &str = "QT_WAYLAND_FRAME_CALLBACK_TIMEOUT";
pub(crate) const NO_FRAME_CALLBACK_TIMEOUT: &str = "0";
const SELF_EXECUTABLE: &str = "/proc/self/exe";
const READ_CHUNK: usize = 4096;
const FRAME_HEADER_LENGTH: usize = 4;
const OUTPUT_CAPACITY: usize = MAXIMUM_FRAME_LENGTH + FRAME_HEADER_LENGTH;

pub(crate) trait EnvironmentSource: Send + Sync {
    fn environment(&self) -> Option<Environment>;
}

impl<Source: EnvironmentSource + ?Sized> EnvironmentSource for Arc<Source> {
    fn environment(&self) -> Option<Environment> {
        Source::environment(self)
    }
}

impl EnvironmentSource for Bus {
    fn environment(&self) -> Option<Environment> {
        self.graphical_environment()
    }
}

pub(crate) struct RecentEnvironment<Source> {
    source: Source,
    recent: Mutex<Option<(Instant, Option<Environment>)>>,
}

impl<Source: EnvironmentSource> RecentEnvironment<Source> {
    pub const fn new(source: Source) -> Self {
        Self {
            source,
            recent: Mutex::new(None),
        }
    }
}

impl<Source: EnvironmentSource> EnvironmentSource for RecentEnvironment<Source> {
    fn environment(&self) -> Option<Environment> {
        let mut recent = self.recent.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((fetched, environment)) = recent.as_ref()
            && fetched.elapsed() < ENVIRONMENT_REUSE
        {
            return environment.clone();
        }
        let environment = self.source.environment();
        *recent = Some((Instant::now(), environment.clone()));
        environment
    }
}

pub(crate) struct ChildWindow {
    pub program: PathBuf,
    pub arguments: Vec<OsString>,
    pub source: Arc<dyn EnvironmentSource>,
    pub(crate) own_environment: Vec<(OsString, OsString)>,
    pub timeout: Duration,
    pub(crate) activator: Arc<dyn Activator>,
}

pub(crate) fn own_environment() -> Vec<(OsString, OsString)> {
    let mut environment: Vec<(OsString, OsString)> = OWN_VARIABLES
        .iter()
        .filter_map(|name| std::env::var_os(name).map(|value| ((*name).into(), value)))
        .collect();
    if let Some(cache) = std::env::var_os(CACHE_DIRECTORY_VARIABLE) {
        environment.push((CACHE_VARIABLE.into(), cache));
    }
    environment.push((PLUGIN_PATH_VARIABLE.into(), QT_PLUGIN_PATH.into()));
    environment.push((CONTROLS_STYLE_VARIABLE.into(), CONTROLS_STYLE.into()));
    environment.push((QUICK_BACKEND_VARIABLE.into(), QUICK_BACKEND.into()));
    environment.push((
        FRAME_CALLBACK_TIMEOUT_VARIABLE.into(),
        NO_FRAME_CALLBACK_TIMEOUT.into(),
    ));
    environment
}

impl ChildWindow {
    pub fn new(source: Arc<dyn EnvironmentSource>, activator: Arc<dyn Activator>) -> Self {
        Self {
            program: PathBuf::from(SELF_EXECUTABLE),
            arguments: vec![WINDOW_COMMAND.into()],
            source,
            own_environment: own_environment(),
            timeout: WINDOW_TIMEOUT,
            activator,
        }
    }

    fn graphical_environment(&self) -> Option<Environment> {
        self.source
            .environment()
            .filter(|environment| has_display(environment))
    }

    fn spawn(&self, environment: Environment) -> io::Result<Child> {
        let mut command = Command::new(&self.program);
        command
            .args(&self.arguments)
            .env_clear()
            .envs(environment)
            .envs(
                self.own_environment
                    .iter()
                    .map(|(name, value)| (name, value)),
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        command.spawn()
    }
}

struct Reaper(Child);

impl Drop for Reaper {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

enum Output {
    Complete(Zeroizing<Vec<u8>>),
    Stopped,
}

fn wait_readable(stdout: &ChildStdout, timeout: Duration) -> io::Result<bool> {
    let mut descriptors = [PollFd::new(stdout, PollFlags::IN)];
    let timeout = Timespec::try_from(timeout).map_err(|_| io::ErrorKind::InvalidInput)?;
    match poll(&mut descriptors, Some(&timeout)) {
        Ok(count) => Ok(count > 0),
        Err(rustix::io::Errno::INTR) => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn frame_length(output: &[u8]) -> Option<usize> {
    output
        .first_chunk::<FRAME_HEADER_LENGTH>()
        .and_then(|header| usize::try_from(u32::from_be_bytes(*header)).ok())
        .map(|length| FRAME_HEADER_LENGTH + length)
        .filter(|&length| output.len() >= length)
}

fn take_ready(output: &mut Zeroizing<Vec<u8>>) -> bool {
    let Some(length) = frame_length(output) else {
        return false;
    };
    let ready = BrokerMessage::decode(&output[FRAME_HEADER_LENGTH..length]).is_ok_and(|message| {
        message
            == BrokerMessage::Hello {
                version: PROTOCOL_VERSION,
            }
    });
    if ready {
        output.drain(..length);
    }
    ready
}

fn read_output(
    stdout: &mut ChildStdout,
    shown: &dyn Fn(),
    stopped: &dyn Fn() -> bool,
    deadline: Instant,
) -> io::Result<Output> {
    let mut output = Zeroizing::new(Vec::with_capacity(OUTPUT_CAPACITY));
    let mut chunk = Zeroizing::new([0; READ_CHUNK]);
    let mut complete_at: Option<Instant> = None;
    let mut ready = false;
    loop {
        if stopped() {
            return Ok(Output::Stopped);
        }
        let limit = complete_at.map_or(deadline, |complete| complete + ANSWER_GRACE);
        let Some(left) = limit.checked_duration_since(Instant::now()) else {
            return Ok(if complete_at.is_some() {
                Output::Complete(output)
            } else {
                Output::Stopped
            });
        };
        if !wait_readable(stdout, left.min(POLL_SLICE))? {
            continue;
        }
        let count = match stdout.read(&mut chunk[..]) {
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        if count == 0 {
            return Ok(Output::Complete(output));
        }
        if output.len() + count > OUTPUT_CAPACITY {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the prompt window wrote too much data",
            ));
        }
        output.extend_from_slice(&chunk[..count]);
        if complete_at.is_some() {
            return Ok(Output::Complete(output));
        }
        if !ready && take_ready(&mut output) {
            ready = true;
            shown();
        }
        if frame_complete(&output) {
            complete_at = Some(Instant::now());
        }
    }
}

fn frame_complete(output: &[u8]) -> bool {
    frame_length(output).is_some()
}

fn decode_answer(id: u32, output: &[u8]) -> Answer {
    let mut reader = output;
    let Ok(Some(frame)) = read_frame(&mut reader) else {
        return Answer::Unavailable;
    };
    if !reader.is_empty() {
        return Answer::Unavailable;
    }
    match BrokerMessage::decode(&frame) {
        Ok(BrokerMessage::Answer {
            id: answer_id,
            answer,
        }) if answer_id == id => answer,
        _ => Answer::Unavailable,
    }
}

impl Window for ChildWindow {
    fn available(&self) -> bool {
        self.graphical_environment().is_some()
    }

    fn show(
        &self,
        prompt: &Prompt,
        text: &WindowText,
        shown: &dyn Fn(),
        stopped: &dyn Fn() -> bool,
    ) -> Answer {
        let Some(environment) = self.graphical_environment() else {
            return Answer::Unavailable;
        };
        let Ok(child) = self.spawn(environment) else {
            return Answer::Unavailable;
        };
        let mut child = Reaper(child);
        let deadline = Instant::now() + input_timeout(&prompt.kind, self.timeout);
        let request = WindowRequest {
            id: prompt.id,
            kind: prompt.kind.clone(),
            text: text.clone(),
        }
        .encode();
        let Some(mut stdin) = child.0.stdin.take() else {
            return Answer::Unavailable;
        };
        let writer = thread::Builder::new()
            .name("prompt-window-input".into())
            .spawn(move || write_frame(&mut stdin, &request));
        if writer.is_err() {
            return Answer::Unavailable;
        }
        let Some(mut stdout) = child.0.stdout.take() else {
            return Answer::Unavailable;
        };
        let pid = child.0.id();
        let activation = std::cell::RefCell::new(None);
        let ready = || {
            *activation.borrow_mut() = self.activator.activate(pid);
            shown();
        };
        let output = read_output(&mut stdout, &ready, stopped, deadline);
        drop(activation);
        match output {
            Ok(Output::Complete(output)) => decode_answer(prompt.id, &output),
            Ok(Output::Stopped) => Answer::Cancelled,
            Err(_) => Answer::Unavailable,
        }
    }
}
