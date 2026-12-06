use std::cell::RefCell;
use std::fs::File;
use std::io;
use std::os::fd::AsFd as _;
use std::rc::Rc;

use cxx_qt_lib::QGuiApplication;
use cxx_qt_lib::QString;
use qtbridge::QApp;
use qtbridge::QVariantConvertible as _;
use zeroize::Zeroizing;

use crate::broker::{harden, tty};
use crate::cli::NAME;
use crate::prompt::frame::{read_frame, write_frame};
use crate::prompt::protocol::{
    Answer, BrokerMessage, MAXIMUM_PIN_LENGTH, PromptKind, WindowRequest,
};

const QML_IMPORT_PATH: &str = env!("AGENT_CRABS_QML_IMPORT_PATH");
const QML_IMPORT_SEPARATOR: char = ':';

const WINDOW: &[u8] = br#"
import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as QQC2
import org.kde.kirigami as Kirigami

QQC2.ApplicationWindow {
    id: root

    required property var backend
    required property string windowTitle
    required property string iconName
    required property string heading
    required property string summary
    required property var detailLabels
    required property var detailValues
    required property string detailsLabel
    required property bool asksPin
    required property string pinLabel
    required property string acceptLabel
    required property string acceptIcon
    required property string declineLabel
    required property string cancelLabel
    required property bool returnAccepts
    property bool finished: false
    readonly property int fittedHeight: Math.ceil(page.implicitHeight) + 2 * Kirigami.Units.gridUnit

    function finish() {
        root.finished = true;
        Qt.quit();
    }

    function accept() {
        if (root.finished || (root.asksPin && pinField.text === "")) {
            return;
        }
        const problem = root.backend.accept(root.asksPin ? pinField.text : "");
        pinField.text = "";
        if (problem === "") {
            root.finish();
        } else {
            problemMessage.text = problem;
            pinField.forceActiveFocus();
        }
    }

    function decline() {
        if (!root.finished) {
            root.backend.decline();
            root.finish();
        }
    }

    function cancel() {
        if (!root.finished) {
            root.backend.cancel();
            root.finish();
        }
    }

    title: root.windowTitle
    flags: Qt.Dialog
    visible: true
    color: Kirigami.Theme.backgroundColor
    width: Kirigami.Units.gridUnit * 30
    minimumWidth: Kirigami.Units.gridUnit * 22
    height: root.fittedHeight
    minimumHeight: root.fittedHeight
    maximumHeight: root.fittedHeight

    onClosing: root.cancel()

    Shortcut {
        sequences: [StandardKey.Cancel]
        onActivated: root.cancel()
    }

    Shortcut {
        sequences: ["Return", "Enter"]
        enabled: root.returnAccepts
        onActivated: root.accept()
    }

    Timer {
        interval: 0
        running: true
        onTriggered: {
            if (!root.backend.shown()) {
                root.finish();
            }
        }
    }

    Component.onCompleted: {
        if (root.asksPin) {
            pinField.forceActiveFocus();
        } else {
            page.forceActiveFocus();
        }
    }

    FocusScope {
        id: page

        anchors.fill: parent
        anchors.margins: Kirigami.Units.gridUnit
        implicitHeight: layout.implicitHeight
        KeyNavigation.tab: acceptButton.visible ? acceptButton : (declineButton.visible ? declineButton : cancelButton)

        ColumnLayout {
            id: layout

            anchors.fill: parent
            spacing: Kirigami.Units.largeSpacing

            RowLayout {
                Layout.fillWidth: true
                spacing: Kirigami.Units.gridUnit

                Kirigami.Icon {
                    Layout.alignment: Qt.AlignTop
                    implicitWidth: Kirigami.Units.iconSizes.huge
                    implicitHeight: Kirigami.Units.iconSizes.huge
                    source: root.iconName
                }

                ColumnLayout {
                    Layout.fillWidth: true
                    Layout.alignment: Qt.AlignVCenter
                    spacing: Kirigami.Units.smallSpacing

                    Kirigami.Heading {
                        Layout.fillWidth: true
                        level: 2
                        wrapMode: Text.Wrap
                        textFormat: Text.PlainText
                        text: root.heading
                    }

                    QQC2.Label {
                        Layout.fillWidth: true
                        wrapMode: Text.Wrap
                        textFormat: Text.PlainText
                        text: root.summary
                    }
                }
            }

            Kirigami.InlineMessage {
                id: problemMessage

                Layout.fillWidth: true
                type: Kirigami.MessageType.Error
                visible: text !== ""
                text: ""
            }

            Kirigami.PasswordField {
                id: pinField

                Layout.fillWidth: true
                visible: root.asksPin
                enabled: root.asksPin
                placeholderText: root.pinLabel
                Accessible.name: root.pinLabel
                onAccepted: root.accept()
            }

            QQC2.ToolButton {
                id: detailsButton

                visible: root.detailLabels.length > 0
                checkable: true
                text: root.detailsLabel
                icon.name: checked ? "arrow-down" : "arrow-right"
            }

            GridLayout {
                Layout.fillWidth: true
                Layout.leftMargin: Kirigami.Units.gridUnit
                visible: detailsButton.checked
                columns: 2
                columnSpacing: Kirigami.Units.largeSpacing
                rowSpacing: Kirigami.Units.smallSpacing

                Repeater {
                    model: root.detailLabels.length * 2

                    QQC2.Label {
                        required property int index
                        readonly property bool isLabel: index % 2 === 0
                        readonly property int row: Math.floor(index / 2)

                        Layout.alignment: (isLabel ? Qt.AlignRight : Qt.AlignLeft) | Qt.AlignTop
                        Layout.fillWidth: !isLabel
                        wrapMode: isLabel ? Text.NoWrap : Text.Wrap
                        textFormat: Text.PlainText
                        text: isLabel ? root.detailLabels[row] + ":" : root.detailValues[row]
                    }
                }
            }

            RowLayout {
                Layout.alignment: Qt.AlignRight
                Layout.topMargin: Kirigami.Units.largeSpacing
                spacing: Kirigami.Units.smallSpacing

                QQC2.Button {
                    id: acceptButton

                    visible: root.acceptLabel !== ""
                    enabled: !root.asksPin || pinField.text !== ""
                    text: root.acceptLabel
                    icon.name: root.acceptIcon
                    KeyNavigation.tab: declineButton.visible ? declineButton : (cancelButton.visible ? cancelButton : detailsButton)
                    onClicked: root.accept()
                }

                QQC2.Button {
                    id: declineButton

                    visible: root.declineLabel !== ""
                    text: root.declineLabel
                    icon.name: "dialog-cancel"
                    KeyNavigation.tab: cancelButton.visible ? cancelButton : detailsButton
                    onClicked: root.decline()
                }

                QQC2.Button {
                    id: cancelButton

                    visible: root.cancelLabel !== ""
                    text: root.cancelLabel
                    icon.name: "dialog-cancel"
                    KeyNavigation.tab: detailsButton
                    onClicked: root.cancel()
                }
            }
        }
    }
}
"#;

mod bridge {
    use std::fs::File;
    use std::io;

    use qtbridge::qobject;
    use zeroize::Zeroizing;

    use crate::prompt::frame::write_frame;
    use crate::prompt::protocol::{Answer, BrokerMessage, PROTOCOL_VERSION};

    pub struct Backend {
        pub asks_pin: bool,
        pub ready: Option<File>,
        pub ready_error: Option<io::Error>,
        pub answer: Option<Answer>,
    }

    #[qobject(NoQmlElement)]
    impl Backend {
        #[qslot]
        fn shown(&mut self) -> bool {
            let Some(mut output) = self.ready.take() else {
                return true;
            };
            let hello = BrokerMessage::Hello {
                version: PROTOCOL_VERSION,
            };
            match write_frame(&mut output, &hello.encode()) {
                Ok(()) => true,
                Err(error) => {
                    self.ready_error = Some(error);
                    false
                }
            }
        }

        #[qslot]
        fn accept(&mut self, pin: String) -> String {
            let pin = Zeroizing::new(pin);
            match super::accepted_answer(self.asks_pin, &pin) {
                Some(answer) => {
                    self.answer = Some(answer);
                    String::new()
                }
                None => super::PIN_TOO_LONG.into(),
            }
        }

        #[qslot]
        fn decline(&mut self) {
            self.answer = Some(Answer::Denied);
        }

        #[qslot]
        fn cancel(&mut self) {
            self.answer = Some(Answer::Cancelled);
        }
    }
}

const OK: &str = "OK";
const CANCEL: &str = "Cancel";
const APPROVE: &str = "Approve";
const DENY: &str = "Deny";
const DETAILS: &str = "Details";
const PIN: &str = "PIN";
const TITLE_SEPARATOR: &str = " \u{2014} ";
pub const PIN_TOO_LONG: &str = "The PIN is too long.";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Content {
    pub title: &'static str,
    pub icon: &'static str,
    pub heading: String,
    pub asks_pin: bool,
    pub accept: &'static str,
    pub accept_icon: &'static str,
    pub decline: &'static str,
    pub cancel: &'static str,
    pub return_accepts: bool,
}

pub fn content(kind: &PromptKind) -> Content {
    let waiting = |title, heading: String| Content {
        title,
        icon: "drive-removable-media-usb-pendrive",
        heading,
        asks_pin: false,
        accept: "",
        accept_icon: "",
        decline: "",
        cancel: CANCEL,
        return_accepts: false,
    };
    match kind {
        PromptKind::Pin { retries } => Content {
            title: "Security Key PIN",
            icon: "dialog-password",
            heading: retries.map_or_else(
                || "Type the PIN of the security key.".into(),
                |retries| format!("Type the PIN of the security key ({retries} attempts remain)."),
            ),
            asks_pin: true,
            accept: OK,
            accept_icon: "dialog-ok",
            decline: "",
            cancel: CANCEL,
            return_accepts: false,
        },
        PromptKind::Confirm => Content {
            title: "Approve Key Use",
            icon: "dialog-question",
            heading: "Do you approve this use of the key?".into(),
            asks_pin: false,
            accept: APPROVE,
            accept_icon: "dialog-ok-apply",
            decline: DENY,
            cancel: "",
            return_accepts: false,
        },
        PromptKind::Notice { .. } => Content {
            title: "Key Used",
            icon: "dialog-information",
            heading: tty::instruction(kind),
            asks_pin: false,
            accept: OK,
            accept_icon: "dialog-ok",
            decline: "",
            cancel: "",
            return_accepts: true,
        },
        PromptKind::Touch => waiting("Touch Security Key", tty::instruction(kind)),
        PromptKind::Select => waiting("Choose Security Key", tty::instruction(kind)),
        PromptKind::NoDevice { .. } => waiting("Connect Security Key", tty::instruction(kind)),
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Description {
    pub summary: String,
    pub labels: Vec<String>,
    pub values: Vec<String>,
}

pub fn description(text: &str) -> Description {
    let mut lines = text.lines();
    let first = lines.next().unwrap_or_default();
    let prefix = format!("{NAME}{}", tty::DETAIL_SEPARATOR);
    let mut shown = Description {
        summary: first.strip_prefix(&prefix).unwrap_or(first).to_owned(),
        ..Description::default()
    };
    for line in lines {
        let (label, value) = line.split_once(tty::DETAIL_SEPARATOR).unwrap_or(("", line));
        shown.labels.push(label.to_owned());
        shown.values.push(value.to_owned());
    }
    shown
}

pub fn window_title(title: &str) -> String {
    format!("{title}{TITLE_SEPARATOR}{NAME}")
}

pub fn accepted_answer(asks_pin: bool, pin: &str) -> Option<Answer> {
    if !asks_pin {
        return Some(Answer::Approved);
    }
    (!pin.is_empty() && pin.len() <= MAXIMUM_PIN_LENGTH)
        .then(|| Answer::Pin(Zeroizing::new(pin.as_bytes().to_vec())))
}

fn show(request: &WindowRequest, ready: File) -> io::Result<Answer> {
    let shown = content(&request.kind);
    let described = description(&request.text);
    let backend = Rc::new(RefCell::new(bridge::Backend {
        asks_pin: shown.asks_pin,
        ready: Some(ready),
        ready_error: None,
        answer: None,
    }));
    let text = |value: &str| value.to_owned().to_qvariant();
    let mut application = QApp::new();
    QGuiApplication::set_desktop_file_name(&QString::from(NAME));
    for path in QML_IMPORT_PATH.split(QML_IMPORT_SEPARATOR) {
        application.add_import_path(path);
    }
    application
        .application_name(NAME)
        .set_initial_object("backend", Rc::clone(&backend))
        .set_initial_property("windowTitle", text(&window_title(shown.title)))
        .set_initial_property("iconName", text(shown.icon))
        .set_initial_property("heading", text(&shown.heading))
        .set_initial_property("summary", text(&described.summary))
        .set_initial_property("detailLabels", described.labels.to_qvariant())
        .set_initial_property("detailValues", described.values.to_qvariant())
        .set_initial_property("detailsLabel", text(DETAILS))
        .set_initial_property("asksPin", shown.asks_pin.to_qvariant())
        .set_initial_property("pinLabel", text(PIN))
        .set_initial_property("acceptLabel", text(shown.accept))
        .set_initial_property("acceptIcon", text(shown.accept_icon))
        .set_initial_property("declineLabel", text(shown.decline))
        .set_initial_property("cancelLabel", text(shown.cancel))
        .set_initial_property("returnAccepts", shown.return_accepts.to_qvariant())
        .load_qml(WINDOW);
    let status = application.run();
    drop(application);
    let mut backend = backend.borrow_mut();
    if let Some(error) = backend.ready_error.take() {
        return Err(error);
    }
    if backend.ready.is_some() {
        return Err(io::Error::other(format!(
            "the prompt window did not open (status {status})"
        )));
    }
    Ok(backend.answer.take().unwrap_or(Answer::Cancelled))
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
    let answer = show(&request, output.try_clone()?)?;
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
    fn each_kind_has_a_title_and_an_icon() {
        for kind in [
            PromptKind::Pin { retries: None },
            PromptKind::Confirm,
            PromptKind::Notice {
                text: "used".into(),
            },
            PromptKind::Touch,
            PromptKind::Select,
            PromptKind::NoDevice { labels: Vec::new() },
        ] {
            let shown = content(&kind);
            assert!(!shown.title.is_empty(), "{kind:?}");
            assert!(!shown.icon.is_empty(), "{kind:?}");
            assert_eq!(
                shown.accept.is_empty(),
                shown.accept_icon.is_empty(),
                "{kind:?}"
            );
        }
    }

    #[test]
    fn the_window_title_names_the_program() {
        assert_eq!(
            window_title("Approve Key Use"),
            "Approve Key Use \u{2014} agent-crabs"
        );
    }

    #[test]
    fn the_request_text_has_a_summary_and_labelled_details() {
        let shown = description(
            "agent-crabs: The program \"ssh\" asks to use a key.\nKey: \"a\" (b, c)\nCommand: \"x: y\"\nloose",
        );
        assert_eq!(shown.summary, "The program \"ssh\" asks to use a key.");
        assert_eq!(shown.labels, ["Key", "Command", ""]);
        assert_eq!(shown.values, ["\"a\" (b, c)", "\"x: y\"", "loose"]);
        assert_eq!(description("").summary, "");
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
