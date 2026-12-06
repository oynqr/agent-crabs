use std::cell::RefCell;
use std::fs::File;
use std::io;
use std::os::fd::AsFd as _;
use std::rc::Rc;
use std::time::Duration;

use slint::ComponentHandle as _;
use zeroize::Zeroizing;

use crate::broker::{harden, tty};
use crate::prompt::frame::{read_frame, write_frame};
use crate::prompt::protocol::{
    Answer, BrokerMessage, MAXIMUM_PIN_LENGTH, PROTOCOL_VERSION, PromptKind, WindowRequest,
};

mod ui {
    slint::slint! {
        #[style = "qt"]
        #[edition = "1.19"]
        import { Button, LineEdit, VerticalBox, HorizontalBox } from "std-widgets.slint";

        export component PromptDialog inherits Window {
            in property <string> heading;
            in property <string> details;
            in property <bool> asks-pin;
            in property <string> accept-label;
            in property <string> decline-label;
            in property <string> cancel-label;
            in property <bool> return-accepts;
            in property <string> problem;
            in-out property <string> pin;
            callback accepted();
            callback declined();
            callback cancelled();

            public function focus-input() {
                if (root.asks-pin) {
                    pin-input.focus();
                } else {
                    keys.focus();
                }
            }

            title: "agent-crabs";
            min-width: 420px;
            preferred-width: 560px;

            keys := FocusScope {
                key-pressed(event) => {
                    if (event.text == Key.Escape) {
                        root.cancelled();
                        return accept;
                    }
                    if (event.text == Key.Return && root.return-accepts) {
                        root.accepted();
                        return accept;
                    }
                    return reject;
                }

                VerticalBox {
                    Text {
                        text: root.heading;
                        font-weight: 700;
                        wrap: word-wrap;
                    }

                    Text {
                        text: root.details;
                        wrap: word-wrap;
                    }

                    if root.problem != "": Text {
                        text: root.problem;
                        wrap: word-wrap;
                    }

                    pin-input := LineEdit {
                        visible: root.asks-pin;
                        enabled: root.asks-pin;
                        height: root.asks-pin ? self.preferred-height : 0px;
                        input-type: password;
                        text <=> root.pin;
                        accepted => {
                            root.accepted();
                        }
                    }

                    Rectangle {
                        vertical-stretch: 1;
                    }

                    HorizontalBox {
                        padding: 0px;
                        alignment: end;
                        vertical-stretch: 0;

                        if root.accept-label != "": Button {
                            text: root.accept-label;
                            primary: true;
                            enabled: !root.asks-pin || root.pin != "";
                            clicked => {
                                root.accepted();
                            }
                        }

                        if root.decline-label != "": Button {
                            text: root.decline-label;
                            clicked => {
                                root.declined();
                            }
                        }

                        if root.cancel-label != "": Button {
                            text: root.cancel-label;
                            clicked => {
                                root.cancelled();
                            }
                        }
                    }
                }
            }
        }
    }
}

use ui::PromptDialog;

const OK: &str = "OK";
const CANCEL: &str = "Cancel";
const APPROVE: &str = "Approve";
const DENY: &str = "Deny";
pub const PIN_TOO_LONG: &str = "The PIN is too long.";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Content {
    pub heading: String,
    pub asks_pin: bool,
    pub accept: &'static str,
    pub decline: &'static str,
    pub cancel: &'static str,
    pub return_accepts: bool,
}

pub fn content(kind: &PromptKind) -> Content {
    let plain = |heading: String, cancel| Content {
        heading,
        asks_pin: false,
        accept: "",
        decline: "",
        cancel,
        return_accepts: false,
    };
    match kind {
        PromptKind::Pin { retries } => Content {
            heading: retries.map_or_else(
                || "Type the PIN of the security key.".into(),
                |retries| format!("Type the PIN of the security key ({retries} attempts remain)."),
            ),
            asks_pin: true,
            accept: OK,
            decline: "",
            cancel: CANCEL,
            return_accepts: false,
        },
        PromptKind::Confirm => Content {
            heading: "Do you approve this use of the key?".into(),
            asks_pin: false,
            accept: APPROVE,
            decline: DENY,
            cancel: "",
            return_accepts: false,
        },
        PromptKind::Notice { .. } => Content {
            heading: tty::instruction(kind),
            asks_pin: false,
            accept: OK,
            decline: "",
            cancel: "",
            return_accepts: true,
        },
        PromptKind::Touch | PromptKind::Select | PromptKind::NoDevice { .. } => {
            plain(tty::instruction(kind), CANCEL)
        }
    }
}

pub fn accepted_answer(asks_pin: bool, pin: &str) -> Option<Answer> {
    if !asks_pin {
        return Some(Answer::Approved);
    }
    (!pin.is_empty() && pin.len() <= MAXIMUM_PIN_LENGTH)
        .then(|| Answer::Pin(Zeroizing::new(pin.as_bytes().to_vec())))
}

fn show(
    request: &WindowRequest,
    shown_now: impl FnOnce() -> io::Result<()> + 'static,
) -> io::Result<Answer> {
    let shown = content(&request.kind);
    let dialog = PromptDialog::new().map_err(io::Error::other)?;
    if let Err(error) = slint::set_xdg_app_id(crate::cli::NAME) {
        eprintln!("the window has no application id: {error}");
    }
    dialog.set_heading(shown.heading.as_str().into());
    dialog.set_details(request.text.as_str().into());
    dialog.set_asks_pin(shown.asks_pin);
    dialog.set_accept_label(shown.accept.into());
    dialog.set_decline_label(shown.decline.into());
    dialog.set_cancel_label(shown.cancel.into());
    dialog.set_return_accepts(shown.return_accepts);
    let answer: Rc<RefCell<Option<Answer>>> = Rc::new(RefCell::new(None));
    let finish = {
        let answer = Rc::clone(&answer);
        let dialog = dialog.as_weak();
        move |chosen: Answer| {
            *answer.borrow_mut() = Some(chosen);
            if let Some(dialog) = dialog.upgrade() {
                let _ = dialog.hide();
            }
        }
    };
    {
        let finish = finish.clone();
        let weak = dialog.as_weak();
        let asks_pin = shown.asks_pin;
        dialog.on_accepted(move || {
            let Some(dialog) = weak.upgrade() else {
                return;
            };
            let pin = dialog.get_pin();
            let entered = !pin.is_empty();
            let chosen = accepted_answer(asks_pin, &pin);
            drop(pin);
            if asks_pin {
                dialog.set_pin(slint::SharedString::new());
            }
            match chosen {
                Some(chosen) => finish(chosen),
                None if entered => dialog.set_problem(PIN_TOO_LONG.into()),
                None => {}
            }
        });
    }
    {
        let finish = finish.clone();
        dialog.on_declined(move || finish(Answer::Denied));
    }
    dialog.on_cancelled(move || finish(Answer::Cancelled));
    dialog.show().map_err(io::Error::other)?;
    dialog.invoke_focus_input();
    let ready_error: Rc<RefCell<Option<io::Error>>> = Rc::default();
    {
        let ready_error = Rc::clone(&ready_error);
        slint::Timer::single_shot(Duration::ZERO, move || {
            if let Err(error) = shown_now() {
                *ready_error.borrow_mut() = Some(error);
                let _ = slint::quit_event_loop();
            }
        });
    }
    slint::run_event_loop().map_err(io::Error::other)?;
    if let Some(error) = ready_error.take() {
        return Err(error);
    }
    Ok(answer.take().unwrap_or(Answer::Cancelled))
}

pub fn run() -> io::Result<()> {
    harden()?;
    let frame = read_frame(&mut io::stdin().lock())?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "the prompt command sent no request",
        )
    })?;
    let request = WindowRequest::decode(&frame)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?;
    let mut output = File::from(io::stdout().as_fd().try_clone_to_owned()?);
    let mut ready_output = output.try_clone()?;
    let answer = show(&request, move || {
        write_frame(
            &mut ready_output,
            &BrokerMessage::Hello {
                version: PROTOCOL_VERSION,
            }
            .encode(),
        )
    })?;
    write_frame(
        &mut output,
        &BrokerMessage::Answer {
            id: request.id,
            answer,
        }
        .encode(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_kind_has_the_buttons_of_its_answers() {
        let pin = content(&PromptKind::Pin { retries: Some(4) });
        assert_eq!(
            pin.heading,
            "Type the PIN of the security key (4 attempts remain)."
        );
        assert!(pin.asks_pin);
        assert!(!pin.return_accepts);
        assert_eq!((pin.accept, pin.decline, pin.cancel), (OK, "", CANCEL));
        let confirm = content(&PromptKind::Confirm);
        assert!(!confirm.asks_pin);
        assert!(!confirm.return_accepts);
        assert_eq!(
            (confirm.accept, confirm.decline, confirm.cancel),
            (APPROVE, DENY, "")
        );
        let touch = content(&PromptKind::Touch);
        assert_eq!(touch.heading, "Touch the security key.");
        assert!(!touch.return_accepts);
        assert_eq!(
            (touch.accept, touch.decline, touch.cancel),
            ("", "", CANCEL)
        );
        let missing = content(&PromptKind::NoDevice {
            labels: vec!["blue \"key\"".into()],
        });
        assert_eq!(
            missing.heading,
            "Connect one of these security keys: \"blue \\\"key\\\"\"."
        );
        let notice = content(&PromptKind::Notice {
            text: "a\u{202e}b".into(),
        });
        assert!(!notice.heading.contains('\u{202e}'));
        assert!(notice.return_accepts);
        assert_eq!((notice.accept, notice.decline, notice.cancel), (OK, "", ""));
    }

    #[test]
    fn only_a_usable_pin_is_accepted() {
        assert_eq!(accepted_answer(false, ""), Some(Answer::Approved));
        assert_eq!(accepted_answer(true, ""), None);
        assert_eq!(
            accepted_answer(true, "2468"),
            Some(Answer::Pin(Zeroizing::new(b"2468".to_vec())))
        );
        assert_eq!(
            accepted_answer(true, &"1".repeat(MAXIMUM_PIN_LENGTH + 1)),
            None
        );
    }
}
