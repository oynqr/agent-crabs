use std::cell::Cell;
use std::collections::HashMap;
use std::fs::{self, File};
use std::os::fd::OwnedFd;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError};
use std::time::{Duration, Instant};

use super::dbus::Bus;
use super::notices::{Notice, NotificationId};
use super::sanitize::clean;
use super::tty::quoted;
use super::{PromptState, Writer, describe, tty};
use crate::daemon::MAXIMUM_WAIT_SECONDS;
use crate::prompt::protocol::{Answer, BrokerMessage, Prompt, PromptKind, TicketUse, WindowText};
use crate::requester::{Requester, is_alive};
use crate::text::NAME;

pub(crate) const INPUT_TIMEOUT: Duration = Duration::from_secs(300);
pub(crate) const TICKET_SUMMARY: &str = "Key signed without a prompt";
pub(crate) const DEVICE_MISSING_SUMMARY: &str = "Security key not connected";
pub(crate) const QUEUED_SUMMARY: &str = "Request waiting for the security key";
pub(crate) const PIN_IN_WINDOW: &str =
    "agent-crabs: To enter the PIN, use the prompt window instead of this terminal.";
pub(crate) const WINDOW_FAILED: &str = "agent-crabs: The prompt window didn't open.";
pub(crate) const MAXIMUM_PENDING_LINES: usize = 16;

pub trait Window: Send + Sync {
    fn available(&self) -> bool;
    fn show(
        &self,
        prompt: &Prompt,
        text: &WindowText,
        shown: &dyn Fn(),
        stopped: &dyn Fn() -> bool,
    ) -> Answer;
}

pub trait Notifier: Send + Sync {
    fn notify(
        &self,
        summary: &str,
        body: &str,
        replaces: Option<NotificationId>,
    ) -> Option<NotificationId>;
}

impl Notifier for Bus {
    fn notify(
        &self,
        summary: &str,
        body: &str,
        replaces: Option<NotificationId>,
    ) -> Option<NotificationId> {
        Self::notify(self, summary, body, replaces)
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct NoNotifier;

impl Notifier for NoNotifier {
    fn notify(&self, _: &str, _: &str, _: Option<NotificationId>) -> Option<NotificationId> {
        None
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct NoWindow;

impl Window for NoWindow {
    fn available(&self) -> bool {
        false
    }

    fn show(&self, _: &Prompt, _: &WindowText, _: &dyn Fn(), _: &dyn Fn() -> bool) -> Answer {
        Answer::Unavailable
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Presentation {
    Window,
    Terminal(String),
    Unavailable,
}

pub(crate) fn decide(
    window_available: bool,
    requester_has_display: bool,
    terminal: Option<&str>,
) -> Presentation {
    if window_available && requester_has_display {
        return Presentation::Window;
    }
    if let Some(terminal) = terminal {
        return Presentation::Terminal(terminal.to_owned());
    }
    if window_available {
        return Presentation::Window;
    }
    Presentation::Unavailable
}

pub(crate) const DEVICE_WAIT_LIMIT: Duration = Duration::from_secs(MAXIMUM_WAIT_SECONDS);

pub(crate) const fn input_timeout(kind: &PromptKind, usual: Duration) -> Duration {
    if matches!(kind, PromptKind::NoDevice { .. }) {
        DEVICE_WAIT_LIMIT
    } else {
        usual
    }
}

const fn needs_input(kind: &PromptKind) -> bool {
    matches!(
        kind,
        PromptKind::Pin { .. } | PromptKind::Confirm | PromptKind::NoDevice { .. }
    )
}

pub(crate) fn escape_markup(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            character => escaped.push(character),
        }
    }
    escaped
}

pub(crate) struct Requested<'prompt> {
    pub prompt: &'prompt Prompt,
    pub terminal: Option<&'prompt str>,
    pub window_text: WindowText,
    pub text: String,
}

fn program_file(pid: u32, pidfd: &OwnedFd) -> Option<String> {
    let exe = fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .and_then(|path| path.to_str().map(str::to_owned));
    is_alive(pidfd).then_some(exe).flatten()
}

pub(crate) struct Presenter {
    pub window: Arc<dyn Window>,
    pub notifier: Arc<dyn Notifier>,
    pub(crate) writer: Arc<Writer>,
    terminals: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    pending: Mutex<HashMap<String, PendingLines>>,
}

#[derive(Default)]
struct PendingLines {
    lines: Vec<(fs::File, String)>,
    dropped: usize,
}

pub(crate) fn dropped_text(count: usize) -> String {
    let keys = if count == 1 { "key" } else { "keys" };
    format!("{NAME}: {count} more {keys} signed without a prompt.")
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Presenter {
    pub fn new(window: Arc<dyn Window>, notifier: Arc<dyn Notifier>, writer: Arc<Writer>) -> Self {
        Self {
            window,
            notifier,
            writer,
            terminals: Mutex::new(HashMap::new()),
            pending: Mutex::new(HashMap::new()),
        }
    }

    pub(super) fn terminal_lock(&self, path: &str) -> Arc<Mutex<()>> {
        Arc::clone(lock(&self.terminals).entry(path.to_owned()).or_default())
    }

    fn tell_terminal(&self, pid: u32, path: &str, line: &str) {
        if let Ok(terminal) = tty::open_for(pid, path) {
            let terminal_lock = self.terminal_lock(path);
            let guard = lock(&terminal_lock);
            let _ = tty::write_line(&terminal, line);
            self.release(path, guard);
        }
    }

    fn tell_terminal_when_free(&self, terminal: File, path: &str, line: String) {
        let terminal_lock = self.terminal_lock(path);
        let mut pending = lock(&self.pending);
        let queued = pending.entry(path.to_owned()).or_default();
        if queued.lines.len() < MAXIMUM_PENDING_LINES {
            queued.lines.push((terminal, line));
        } else {
            queued.dropped += 1;
        }
        let guard = match terminal_lock.try_lock() {
            Ok(guard) => guard,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => return,
        };
        drop(pending);
        self.release(path, guard);
    }

    fn release(&self, path: &str, guard: MutexGuard<'_, ()>) {
        loop {
            let mut pending = lock(&self.pending);
            let queued = pending.remove(path).unwrap_or_default();
            if queued.lines.is_empty() {
                drop(guard);
                drop(pending);
                return;
            }
            drop(pending);
            for (terminal, line) in &queued.lines {
                let _ = tty::write_line(terminal, line);
            }
            if queued.dropped > 0
                && let Some((terminal, _)) = queued.lines.last()
            {
                let _ = tty::write_line(terminal, &dropped_text(queued.dropped));
            }
        }
    }

    pub(super) fn flush_pending(&self, path: &str) {
        let terminal_lock = self.terminal_lock(path);
        let guard = lock(&terminal_lock);
        self.release(path, guard);
    }

    pub fn present(&self, prompt: &Prompt, pidfd: Option<&OwnedFd>, state: &PromptState) {
        let id = prompt.id;
        let stopped = || state.is_closed(id);
        if stopped() {
            return;
        }
        let pid = prompt.requester.pid;
        let alive = pidfd.is_some_and(is_alive);
        let exe = pidfd.and_then(|pidfd| program_file(pid, pidfd));
        let window_text = tty::window_text(prompt, exe.as_deref());
        let requested = Requested {
            prompt,
            terminal: prompt.requester.tty.as_deref().filter(|_| alive),
            text: tty::rendered(&window_text),
            window_text,
        };
        let window_available = self.window.available();
        let presentation = decide(
            window_available,
            window_available && alive && describe::environment_has_display(pid),
            requested.terminal,
        );
        let answer = match presentation.clone() {
            Presentation::Window => {
                let announced = Cell::new(false);
                let answer = self.in_window(&requested, &stopped, &announced);
                match requested.terminal {
                    Some(path) if answer == Answer::Unavailable && !stopped() => {
                        if announced.get() {
                            self.tell_terminal(pid, path, WINDOW_FAILED);
                        }
                        self.on_terminal(path, &requested, &stopped, false)
                    }
                    _ => Some(answer),
                }
            }
            Presentation::Terminal(path) => {
                self.on_terminal(&path, &requested, &stopped, window_available)
            }
            Presentation::Unavailable => Some(Answer::Unavailable),
        };
        let answer = answer.filter(|answer| {
            presentation == Presentation::Unavailable
                || needs_input(&prompt.kind)
                || *answer != Answer::Unavailable
        });
        if let Some(answer) = answer
            && !stopped()
        {
            let _ = self.writer.send(&BrokerMessage::Answer { id, answer });
        }
    }

    fn in_window(
        &self,
        requested: &Requested<'_>,
        stopped: &dyn Fn() -> bool,
        announced: &Cell<bool>,
    ) -> Answer {
        let announce = || {
            if matches!(requested.prompt.kind, PromptKind::Pin { .. })
                && let Some(path) = requested.terminal
                && !announced.replace(true)
            {
                self.tell_terminal(requested.prompt.requester.pid, path, PIN_IN_WINDOW);
            }
        };
        self.window
            .show(requested.prompt, &requested.window_text, &announce, stopped)
    }

    fn on_terminal(
        &self,
        path: &str,
        requested: &Requested<'_>,
        stopped: &dyn Fn() -> bool,
        window_available: bool,
    ) -> Option<Answer> {
        let answer = self.use_terminal(path, requested, stopped, window_available);
        self.flush_pending(path);
        answer
    }

    fn use_terminal(
        &self,
        path: &str,
        requested: &Requested<'_>,
        stopped: &dyn Fn() -> bool,
        window_available: bool,
    ) -> Option<Answer> {
        let prompt = requested.prompt;
        let Ok(terminal) = tty::open_for(prompt.requester.pid, path) else {
            return Some(if window_available {
                self.window
                    .show(prompt, &requested.window_text, &|| {}, stopped)
            } else {
                Answer::Unavailable
            });
        };
        let request = &requested.text;
        let instruction = tty::instruction(&prompt.kind);
        let terminal_lock = self.terminal_lock(path);
        let guard = lock(&terminal_lock);
        if !needs_input(&prompt.kind) {
            let _ = tty::write_line(&terminal, &format!("{request}\n{instruction}"));
            return None;
        }
        if let Some(refusal) = tty::input_refusal(prompt, &terminal) {
            let refused = if matches!(prompt.kind, PromptKind::NoDevice { .. }) {
                format!("{NAME}: {}", device_missing_text(prompt))
            } else {
                format!(
                    "{request}\n{NAME}: This terminal can't accept input because {}.",
                    refusal.reason()
                )
            };
            if window_available {
                drop(guard);
                let announced = Cell::new(false);
                let answer = self.in_window(requested, stopped, &announced);
                if answer == Answer::Unavailable && !stopped() {
                    let _guard = lock(&terminal_lock);
                    let correction = if announced.get() {
                        format!("{WINDOW_FAILED}\n{refused}")
                    } else {
                        refused
                    };
                    let _ = tty::write_line(&terminal, &correction);
                }
                return Some(answer);
            }
            let _ = tty::write_line(&terminal, &refused);
            return Some(Answer::Unavailable);
        }
        let deadline = Instant::now() + input_timeout(&prompt.kind, INPUT_TIMEOUT);
        if matches!(prompt.kind, PromptKind::NoDevice { .. }) {
            let waiting = format!("{request}\n{instruction} {}", tty::STOP_WAITING);
            return Some(
                match tty::wait_for_enter(&terminal, &waiting, stopped, deadline) {
                    Ok(()) => Answer::Cancelled,
                    Err(_) => Answer::Unavailable,
                },
            );
        }
        let shown = format!("{request}\n{instruction}");
        Some(if matches!(prompt.kind, PromptKind::Confirm) {
            match tty::read_confirmation(&terminal, &shown, stopped, deadline) {
                Ok(Some(true)) => Answer::Approved,
                Ok(Some(false)) => Answer::Denied,
                Ok(None) => Answer::Cancelled,
                Err(_) => Answer::Unavailable,
            }
        } else {
            match tty::read_pin(&terminal, &shown, stopped, deadline) {
                Ok(Some(pin)) => Answer::Pin(pin),
                Ok(None) => Answer::Cancelled,
                Err(_) => Answer::Unavailable,
            }
        })
    }

    #[cfg(test)]
    pub(crate) fn ticket_used(&self, ticket: &TicketUse) {
        self.announce(&Notice::TicketUsed(Box::new(ticket.clone())), 1, None);
    }

    #[cfg(test)]
    pub(crate) fn device_missing(&self, prompt: &Prompt) {
        self.announce(&Notice::DeviceMissing(Box::new(prompt.clone())), 1, None);
    }

    pub(crate) fn announce(
        &self,
        notice: &Notice,
        count: u32,
        replaces: Option<NotificationId>,
    ) -> Option<NotificationId> {
        let (summary, requester) = match notice {
            Notice::TicketUsed(ticket) => (TICKET_SUMMARY, &ticket.requester),
            Notice::DeviceMissing(prompt) => (DEVICE_MISSING_SUMMARY, &prompt.requester),
            Notice::Queued(prompt) => (QUEUED_SUMMARY, &prompt.requester),
        };
        let body = notice_text(notice, count);
        let shown = self
            .notifier
            .notify(summary, &escape_markup(&body), replaces);
        if shown.is_none() {
            self.tell_requester(requester, &body);
        }
        shown
    }

    fn tell_requester(&self, requester: &Requester, body: &str) {
        let Some(path) = &requester.tty else {
            return;
        };
        let holders = std::iter::once(requester.pid)
            .chain(requester.ancestors.iter().map(|ancestor| ancestor.pid));
        if let Some(terminal) = holders
            .into_iter()
            .find_map(|pid| tty::open_for(pid, path).ok())
        {
            self.tell_terminal_when_free(terminal, path, format!("{NAME}: {body}"));
        }
    }
}

pub fn notice_text(notice: &Notice, count: u32) -> String {
    match notice {
        Notice::TicketUsed(ticket) if count > 1 => format!(
            "The key {} ({}) signed {count} times without a prompt for {}. The program was {} (last process {}).",
            quoted(&ticket.key.comment),
            clean(&ticket.key.fingerprint),
            tty::purpose_text(&ticket.purpose),
            quoted(&ticket.requester.comm),
            ticket.requester.pid,
        ),
        Notice::TicketUsed(ticket) => ticket_text(ticket),
        Notice::DeviceMissing(prompt) if count > 1 => format!(
            "The program {} (last process {}) asked {count} times to use the key {} for {}, but no security key that can decrypt the key is connected. {}",
            quoted(&prompt.requester.comm),
            prompt.requester.pid,
            quoted(&prompt.key.comment),
            tty::purpose_text(&prompt.purpose),
            connect_text(prompt),
        ),
        Notice::DeviceMissing(prompt) => device_missing_text(prompt),
        Notice::Queued(prompt) if count > 1 => format!(
            "The program {} (last process {}) asked {count} times to use the key {} for {}. The requests wait until an earlier security key request ends.",
            quoted(&prompt.requester.comm),
            prompt.requester.pid,
            quoted(&prompt.key.comment),
            tty::purpose_text(&prompt.purpose),
        ),
        Notice::Queued(prompt) => format!(
            "The program {} (process {}) asked to use the key {} for {}. The request waits until an earlier security key request ends.",
            quoted(&prompt.requester.comm),
            prompt.requester.pid,
            quoted(&prompt.key.comment),
            tty::purpose_text(&prompt.purpose),
        ),
    }
}

fn connect_text(prompt: &Prompt) -> String {
    let labels = match &prompt.kind {
        PromptKind::NoDevice { labels } => labels.as_slice(),
        _ => &[],
    };
    if labels.is_empty() {
        "Connect a security key that can decrypt the key and try again.".to_owned()
    } else {
        let labels: Vec<String> = labels.iter().map(|label| quoted(label)).collect();
        format!(
            "Connect one of these security keys and try again: {}.",
            labels.join(", ")
        )
    }
}

pub(crate) fn device_missing_text(prompt: &Prompt) -> String {
    let connect = connect_text(prompt);
    format!(
        "The program {} (process {}) asked to use the key {} for {}, but no security key that can decrypt the key is connected. {connect}",
        quoted(&prompt.requester.comm),
        prompt.requester.pid,
        quoted(&prompt.key.comment),
        tty::purpose_text(&prompt.purpose),
    )
}

pub(crate) fn ticket_text(ticket: &TicketUse) -> String {
    format!(
        "The key {} ({}) signed without a prompt for {}. The program was {} (process {}).",
        quoted(&ticket.key.comment),
        clean(&ticket.key.fingerprint),
        tty::purpose_text(&ticket.purpose),
        quoted(&ticket.requester.comm),
        ticket.requester.pid,
    )
}
