use std::sync::Arc;
use std::time::{Duration, Instant};

use super::dbus::Bus;
use super::sanitize::clean;
use super::{PromptState, Writer, describe, tty};
use crate::prompt::protocol::{Answer, BrokerMessage, Prompt, PromptKind, TicketUse};

pub const INPUT_TIMEOUT: Duration = Duration::from_secs(300);
const NAME: &str = "agent-crabs";
pub const TICKET_SUMMARY: &str = "agent-crabs: a key signed without a prompt";
pub const PIN_IN_WINDOW: &str = "agent-crabs: type the PIN in the window, not in this terminal.";

pub trait Window: Send + Sync {
    fn available(&self) -> bool;
    fn show(&self, prompt: &Prompt, stopped: &dyn Fn() -> bool) -> Answer;
}

pub trait Notifier: Send + Sync {
    fn notify(&self, summary: &str, body: &str) -> bool;
}

impl Notifier for Bus {
    fn notify(&self, summary: &str, body: &str) -> bool {
        Self::notify(self, summary, body)
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct NoNotifier;

impl Notifier for NoNotifier {
    fn notify(&self, _: &str, _: &str) -> bool {
        false
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct NoWindow;

impl Window for NoWindow {
    fn available(&self) -> bool {
        false
    }

    fn show(&self, _: &Prompt, _: &dyn Fn() -> bool) -> Answer {
        Answer::Unavailable
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Presentation {
    Window,
    Terminal(String),
    Unavailable,
}

pub fn decide(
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

const fn needs_input(kind: &PromptKind) -> bool {
    matches!(kind, PromptKind::Pin { .. } | PromptKind::Confirm)
}

pub struct Presenter {
    pub window: Arc<dyn Window>,
    pub notifier: Arc<dyn Notifier>,
    pub writer: Arc<Writer>,
}

fn tell_terminal(prompt: &Prompt, line: &str) {
    if let Some(path) = &prompt.requester.tty
        && let Ok(terminal) = tty::open_for(prompt.requester.pid, path)
    {
        let _ = tty::write_line(&terminal, line);
    }
}

impl Presenter {
    pub fn present(&self, prompt: &Prompt, state: &PromptState) {
        let id = prompt.id;
        let stopped = || state.is_closed(id);
        if stopped() {
            return;
        }
        let window_available = self.window.available();
        let presentation = decide(
            window_available,
            window_available && describe::environment_has_display(prompt.requester.pid),
            prompt.requester.tty.as_deref(),
        );
        let answer = match presentation {
            Presentation::Window => Some(self.in_window(prompt, &stopped)),
            Presentation::Terminal(path) => {
                self.on_terminal(&path, prompt, &stopped, window_available)
            }
            Presentation::Unavailable => Some(Answer::Unavailable),
        };
        if let Some(answer) = answer
            && !stopped()
        {
            let _ = self.writer.send(&BrokerMessage::Answer { id, answer });
        }
    }

    fn in_window(&self, prompt: &Prompt, stopped: &dyn Fn() -> bool) -> Answer {
        if matches!(prompt.kind, PromptKind::Pin { .. }) {
            tell_terminal(prompt, PIN_IN_WINDOW);
        }
        self.window.show(prompt, stopped)
    }

    fn on_terminal(
        &self,
        path: &str,
        prompt: &Prompt,
        stopped: &dyn Fn() -> bool,
        window_available: bool,
    ) -> Option<Answer> {
        let Ok(terminal) = tty::open_for(prompt.requester.pid, path) else {
            return Some(if window_available {
                self.window.show(prompt, stopped)
            } else {
                Answer::Unavailable
            });
        };
        let request = tty::request_text(prompt);
        let instruction = tty::instruction(&prompt.kind);
        if !needs_input(&prompt.kind) {
            let _ = tty::write_line(&terminal, &format!("{request}\n{instruction}"));
            return None;
        }
        if let Some(refusal) = tty::input_refusal(prompt, &terminal) {
            if window_available {
                return Some(self.in_window(prompt, stopped));
            }
            let _ = tty::write_line(
                &terminal,
                &format!(
                    "{request}\n{NAME}: input is not possible on this terminal: {}.",
                    refusal.reason()
                ),
            );
            return Some(Answer::Unavailable);
        }
        if tty::write_text(&terminal, &format!("{request}\n{instruction}")).is_err() {
            return Some(Answer::Unavailable);
        }
        let deadline = Instant::now() + INPUT_TIMEOUT;
        Some(if matches!(prompt.kind, PromptKind::Confirm) {
            match tty::read_confirmation(&terminal, stopped, deadline) {
                Ok(Some(true)) => Answer::Approved,
                Ok(Some(false)) => Answer::Denied,
                Ok(None) => Answer::Cancelled,
                Err(_) => Answer::Unavailable,
            }
        } else {
            match tty::read_pin(&terminal, stopped, deadline) {
                Ok(Some(pin)) => Answer::Pin(pin),
                Ok(None) => Answer::Cancelled,
                Err(_) => Answer::Unavailable,
            }
        })
    }

    pub fn ticket_used(&self, ticket: &TicketUse) {
        let body = ticket_text(ticket);
        if self.notifier.notify(TICKET_SUMMARY, &body) {
            return;
        }
        let Some(path) = &ticket.requester.tty else {
            return;
        };
        let Ok(terminal) = tty::open_for(ticket.requester.pid, path) else {
            return;
        };
        let _ = tty::write_line(&terminal, &format!("{NAME}: {body}"));
    }
}

pub fn ticket_text(ticket: &TicketUse) -> String {
    format!(
        "the key \"{}\" ({}) signed without a prompt for the program \"{}\" (process {}), for {}.",
        clean(&ticket.key.comment),
        clean(&ticket.key.fingerprint),
        clean(&ticket.requester.comm),
        ticket.requester.pid,
        tty::purpose_text(&ticket.purpose),
    )
}
