use std::sync::Arc;
use std::time::{Duration, Instant};

use super::sanitize::clean;
use super::{PromptState, Writer, describe, tty};
use crate::prompt::protocol::{Answer, BrokerMessage, Prompt, PromptKind, TicketUse};

pub const INPUT_TIMEOUT: Duration = Duration::from_secs(300);
const NAME: &str = "agent-crabs";

pub trait Window: Send + Sync {
    fn available(&self) -> bool;
    fn show(&self, prompt: &Prompt, stopped: &dyn Fn() -> bool) -> Answer;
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
    pub writer: Arc<Writer>,
}

impl Presenter {
    pub fn present(&self, prompt: &Prompt, state: &PromptState) {
        let id = prompt.id;
        let stopped = || state.is_closed(id);
        if stopped() {
            return;
        }
        let presentation = decide(
            self.window.available(),
            describe::environment_has_display(prompt.requester.pid),
            prompt.requester.tty.as_deref(),
        );
        let answer = match presentation {
            Presentation::Window => Some(self.window.show(prompt, &stopped)),
            Presentation::Terminal(path) => self.on_terminal(&path, prompt, &stopped),
            Presentation::Unavailable => Some(Answer::Unavailable),
        };
        if let Some(answer) = answer
            && !stopped()
        {
            let _ = self.writer.send(&BrokerMessage::Answer { id, answer });
        }
    }

    fn without_terminal(&self, prompt: &Prompt, stopped: &dyn Fn() -> bool) -> Answer {
        if self.window.available() {
            self.window.show(prompt, stopped)
        } else {
            Answer::Unavailable
        }
    }

    fn on_terminal(
        &self,
        path: &str,
        prompt: &Prompt,
        stopped: &dyn Fn() -> bool,
    ) -> Option<Answer> {
        let Ok(terminal) = tty::open(path) else {
            return Some(self.without_terminal(prompt, stopped));
        };
        let request = tty::request_text(prompt);
        let instruction = tty::instruction(&prompt.kind);
        if !needs_input(&prompt.kind) {
            let _ = tty::write_line(&terminal, &format!("{request}\n{instruction}"));
            return None;
        }
        if let Some(refusal) = tty::input_refusal(prompt, &terminal) {
            if self.window.available() {
                return Some(self.window.show(prompt, stopped));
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
        let Some(path) = &ticket.requester.tty else {
            return;
        };
        let Ok(terminal) = tty::open(path) else {
            return;
        };
        let _ = tty::write_line(
            &terminal,
            &format!(
                "{NAME}: the key \"{}\" ({}) signed without a prompt for the program \"{}\" (process {}), for {}.",
                clean(&ticket.key.comment),
                clean(&ticket.key.fingerprint),
                clean(&ticket.requester.comm),
                ticket.requester.pid,
                tty::purpose_text(&ticket.purpose),
            ),
        );
    }
}
