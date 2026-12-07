use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Read as _, Write as _};
use std::os::fd::AsFd;
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{Mode, OFlags};
use rustix::termios::{
    LocalModes, OptionalActions, SpecialCodeIndex, Termios, tcgetattr, tcsetattr,
};
use zeroize::Zeroizing;

use super::sanitize::clean;
use crate::prompt::protocol::{
    Detail, MAXIMUM_PIN_LENGTH, Prompt, PromptKind, Purpose, WindowText,
};
use crate::requester::ProcessStat;
use crate::text::NAME;

pub(crate) const TERMINAL_PREFIXES: [&str; 2] = ["/dev/pts/", "/dev/tty"];
pub(crate) const STANDARD_DESCRIPTORS: [u32; 3] = [0, 1, 2];
pub(crate) const INPUT_SLICE: Duration = Duration::from_millis(100);
const INTERRUPT: u8 = 0x03;
const END_OF_TEXT: u8 = 0x04;
const BACKSPACE: u8 = 0x08;
const KILL_LINE: u8 = 0x15;
const ESCAPE: u8 = 0x1b;
pub(crate) const STOP_WAITING: &str = "To stop waiting, press Enter.";
const NO_INPUT: usize = 0;
const CONTROL_SEQUENCE: u8 = b'[';
const SINGLE_SHIFT: u8 = b'O';
const SEQUENCE_FINAL_FIRST: u8 = 0x40;
const SEQUENCE_FINAL_LAST: u8 = 0x7e;
const CONTINUATION_MASK: u8 = 0b1100_0000;
const CONTINUATION: u8 = 0b1000_0000;
const DELETE: u8 = 0x7f;
const CARRIAGE_RETURN: u8 = b'\r';
const LINE_FEED: u8 = b'\n';
const READ_CHUNK: usize = 64;
const LONE_ESCAPE_WAIT: Duration = Duration::from_millis(50);
const MAXIMUM_CONFIRM_LENGTH: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InputRefusal {
    Forwarded,
    NotForeground,
    NotCanonical,
    OtherTerminal,
}

impl InputRefusal {
    pub(crate) const fn reason(self) -> &'static str {
        match self {
            Self::Forwarded => "the request comes from a forwarded connection",
            Self::NotForeground => {
                "the requesting program isn't running in the foreground of the terminal"
            }
            Self::NotCanonical => "the terminal isn't waiting for a full line of input",
            Self::OtherTerminal => "the requesting program doesn't use this terminal",
        }
    }
}

pub fn open(path: &str) -> io::Result<File> {
    if !TERMINAL_PREFIXES.iter().any(|prefix| {
        path.strip_prefix(prefix)
            .is_some_and(|rest| !rest.is_empty())
    }) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "The path isn't a terminal.",
        ));
    }
    let descriptor = rustix::fs::open(
        path,
        OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )?;
    let terminal = File::from(descriptor);
    let metadata = terminal.metadata()?;
    if !metadata.file_type().is_char_device()
        || metadata.uid() != rustix::process::getuid().as_raw()
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "The terminal doesn't belong to this user.",
        ));
    }
    Ok(terminal)
}

pub(crate) fn open_for(pid: u32, path: &str) -> io::Result<File> {
    let terminal = open(path)?;
    let metadata = terminal.metadata()?;
    let held = STANDARD_DESCRIPTORS.iter().any(|descriptor| {
        let link = format!("/proc/{pid}/fd/{descriptor}");
        fs::read_link(&link).is_ok_and(|target| target.as_os_str() == path)
            && fs::metadata(&link)
                .is_ok_and(|held| held.dev() == metadata.dev() && held.ino() == metadata.ino())
    });
    if !held {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "The requesting program doesn't hold this terminal.",
        ));
    }
    Ok(terminal)
}

pub(crate) fn input_refusal(prompt: &Prompt, terminal: &File) -> Option<InputRefusal> {
    if !prompt.forwarded_via.is_empty() {
        return Some(InputRefusal::Forwarded);
    }
    let Ok(stat) = ProcessStat::read(prompt.requester.pid) else {
        return Some(InputRefusal::OtherTerminal);
    };
    let same_device = terminal
        .metadata()
        .is_ok_and(|metadata| metadata.rdev() == u64::from(stat.tty));
    if !same_device {
        return Some(InputRefusal::OtherTerminal);
    }
    if stat.terminal_process_group <= 0 || stat.process_group != stat.terminal_process_group {
        return Some(InputRefusal::NotForeground);
    }
    if !tcgetattr(terminal).is_ok_and(|modes| modes.local_modes.contains(LocalModes::ICANON)) {
        return Some(InputRefusal::NotCanonical);
    }
    None
}

struct Restore<'terminal> {
    terminal: &'terminal File,
    original: Termios,
}

impl Drop for Restore<'_> {
    fn drop(&mut self) {
        let _ = tcsetattr(self.terminal, OptionalActions::Now, &self.original);
    }
}

fn wait_readable(terminal: impl AsFd, timeout: Duration) -> io::Result<bool> {
    let mut descriptors = [PollFd::new(&terminal, PollFlags::IN)];
    let timeout = Timespec::try_from(timeout).map_err(|_| io::ErrorKind::InvalidInput)?;
    match poll(&mut descriptors, Some(&timeout)) {
        Ok(count) => Ok(count > 0),
        Err(rustix::io::Errno::INTR) => Ok(false),
        Err(error) => Err(error.into()),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Escape {
    None,
    Started,
    Sequence,
}

fn remove_character(secret: &mut Vec<u8>) {
    while let Some(byte) = secret.pop() {
        if byte & CONTINUATION_MASK != CONTINUATION {
            break;
        }
    }
}

pub fn quoted(text: &str) -> String {
    let cleaned = clean(text);
    let mut quoted = String::with_capacity(cleaned.len() + 2);
    quoted.push('"');
    for character in cleaned.chars() {
        if matches!(character, '"' | '\\') {
            quoted.push('\\');
        }
        quoted.push(character);
    }
    quoted.push('"');
    quoted
}

#[cfg(test)]
pub(crate) fn read_secret(
    terminal: &File,
    maximum_length: usize,
    stopped: &dyn Fn() -> bool,
    deadline: Instant,
) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    read_secret_after(terminal, "", maximum_length, stopped, deadline)
}

fn read_secret_after(
    mut terminal: &File,
    shown: &str,
    maximum_length: usize,
    stopped: &dyn Fn() -> bool,
    deadline: Instant,
) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let original = tcgetattr(terminal)?;
    let mut quiet = original.clone();
    quiet
        .local_modes
        .remove(LocalModes::ECHO | LocalModes::ICANON | LocalModes::ISIG);
    quiet.special_codes[SpecialCodeIndex::VMIN] = 1;
    quiet.special_codes[SpecialCodeIndex::VTIME] = 0;
    tcsetattr(terminal, OptionalActions::Flush, &quiet)?;
    let _restore = Restore { terminal, original };
    write_text(terminal, shown)?;
    let mut secret = Zeroizing::new(Vec::with_capacity(maximum_length));
    let mut chunk = Zeroizing::new([0; READ_CHUNK]);
    let mut escape = Escape::None;
    loop {
        if stopped() {
            return Ok(None);
        }
        let Some(left) = deadline.checked_duration_since(Instant::now()) else {
            return Ok(None);
        };
        if !wait_readable(terminal, left.min(INPUT_SLICE))? {
            continue;
        }
        let count = match terminal.read(&mut chunk[..]) {
            Ok(0) => return Ok(None),
            Ok(count) => count,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(error) => return Err(error),
        };
        for byte in &chunk[..count] {
            match (escape, *byte) {
                (Escape::None, _) => {}
                (_, ESCAPE) => {
                    escape = Escape::Started;
                    continue;
                }
                (_, CARRIAGE_RETURN | LINE_FEED | INTERRUPT | END_OF_TEXT) => {
                    return Ok(None);
                }
                (Escape::Started, byte) => {
                    escape = if matches!(byte, CONTROL_SEQUENCE | SINGLE_SHIFT) {
                        Escape::Sequence
                    } else {
                        Escape::None
                    };
                    continue;
                }
                (Escape::Sequence, byte) => {
                    if (SEQUENCE_FINAL_FIRST..=SEQUENCE_FINAL_LAST).contains(&byte) {
                        escape = Escape::None;
                    }
                    continue;
                }
            }
            match *byte {
                INTERRUPT | END_OF_TEXT => return Ok(None),
                CARRIAGE_RETURN | LINE_FEED => return Ok(Some(secret)),
                BACKSPACE | DELETE => remove_character(&mut secret),
                KILL_LINE => secret.clear(),
                ESCAPE => escape = Escape::Started,
                byte if secret.len() < maximum_length => secret.push(byte),
                _ => {}
            }
        }
        if escape == Escape::Started && !wait_readable(terminal, LONE_ESCAPE_WAIT)? {
            return Ok(None);
        }
    }
}

pub(crate) fn read_pin(
    terminal: &File,
    shown: &str,
    stopped: &dyn Fn() -> bool,
    deadline: Instant,
) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let pin = read_secret_after(terminal, shown, MAXIMUM_PIN_LENGTH, stopped, deadline);
    write_line(terminal, "")?;
    pin
}

pub(crate) fn wait_for_enter(
    terminal: &File,
    shown: &str,
    stopped: &dyn Fn() -> bool,
    deadline: Instant,
) -> io::Result<()> {
    let read = read_secret_after(terminal, shown, NO_INPUT, stopped, deadline);
    write_line(terminal, "")?;
    read.map(drop)
}

pub(crate) fn read_confirmation(
    terminal: &File,
    shown: &str,
    stopped: &dyn Fn() -> bool,
    deadline: Instant,
) -> io::Result<Option<bool>> {
    let answer = read_secret_after(terminal, shown, MAXIMUM_CONFIRM_LENGTH, stopped, deadline)?;
    write_line(terminal, "")?;
    Ok(answer.map(|answer| {
        let answer = String::from_utf8_lossy(&answer).trim().to_ascii_lowercase();
        answer == "y" || answer == "yes"
    }))
}

pub(crate) fn write_line(mut terminal: &File, line: &str) -> io::Result<()> {
    let mut text = line.replace('\n', "\r\n");
    text.push_str("\r\n");
    terminal.write_all(text.as_bytes())
}

pub(crate) fn write_text(mut terminal: &File, text: &str) -> io::Result<()> {
    terminal.write_all(text.replace('\n', "\r\n").as_bytes())
}

pub(crate) fn purpose_text(purpose: &Purpose) -> String {
    match purpose {
        Purpose::Unknown => "an unknown purpose".into(),
        Purpose::UserAuthentication { user, host_key } => match host_key {
            Some(host_key) => format!(
                "an SSH login as {} to the host with the host key {}",
                quoted(user),
                clean(host_key)
            ),
            None => format!("an SSH login as {}", quoted(user)),
        },
        Purpose::Signature { namespace } => {
            format!("a signature in the namespace {}", quoted(namespace))
        }
        Purpose::Management { operation } => format!("the operation {}", quoted(operation)),
    }
}

const DETAIL_SEPARATOR: &str = ": ";

fn push_detail(text: &mut WindowText, label: &str, value: &str) {
    text.details.push(Detail {
        label: label.to_owned(),
        value: value.to_owned(),
    });
}

pub fn request_text(prompt: &Prompt, exe: Option<&str>) -> String {
    rendered(&window_text(prompt, exe))
}

pub(crate) fn rendered(window_text: &WindowText) -> String {
    let mut text = format!("{NAME}{DETAIL_SEPARATOR}{}", window_text.summary);
    for detail in &window_text.details {
        let _ = write!(text, "\n{}{DETAIL_SEPARATOR}{}", detail.label, detail.value);
    }
    text
}

pub fn window_text(prompt: &Prompt, exe: Option<&str>) -> WindowText {
    let requester = &prompt.requester;
    let mut text = WindowText {
        summary: format!(
            "The program {} (process {}) asks to use the key {} for {}.",
            quoted(&requester.comm),
            requester.pid,
            quoted(&prompt.key.comment),
            purpose_text(&prompt.purpose),
        ),
        details: Vec::new(),
    };
    push_detail(
        &mut text,
        "Key",
        &format!(
            "{} ({}, {})",
            quoted(&prompt.key.comment),
            clean(&prompt.key.algorithm),
            clean(&prompt.key.fingerprint)
        ),
    );
    if let Some(exe) = exe {
        push_detail(&mut text, "Program file", &quoted(exe));
    }
    if let Some(command) = requester.argv.first() {
        let mut line = quoted(command);
        for argument in requester.argv.iter().skip(1) {
            let _ = write!(line, " {}", quoted(argument));
        }
        if requester.arguments_truncated {
            line.push_str(" (the list of arguments is truncated)");
        }
        push_detail(&mut text, "Command", &line);
    }
    if !prompt.forwarded_via.is_empty() {
        let hops: Vec<String> = prompt.forwarded_via.iter().map(|hop| clean(hop)).collect();
        push_detail(&mut text, "Forwarded through", &hops.join(", "));
    }
    if !requester.ancestors.is_empty() {
        let parents: Vec<String> = requester
            .ancestors
            .iter()
            .map(|ancestor| format!("{} (process {})", quoted(&ancestor.comm), ancestor.pid))
            .collect();
        push_detail(&mut text, "Started by", &parents.join(", "));
    }
    text
}

pub(crate) fn pin_request(retries: Option<u32>) -> String {
    match retries {
        Some(1) => "Enter the PIN for the security key (1 attempt remains)".into(),
        Some(retries) => {
            format!("Enter the PIN for the security key ({retries} attempts remain)")
        }
        None => "Enter the PIN for the security key".into(),
    }
}

pub(crate) fn instruction(kind: &PromptKind) -> String {
    match kind {
        PromptKind::Touch => "Touch the security key.".into(),
        PromptKind::Select => "Touch the security key that you want to use next.".into(),
        PromptKind::Pin { retries } => format!("{}: ", pin_request(*retries)),
        PromptKind::NoDevice { labels } => {
            let labels: Vec<String> = labels.iter().map(|label| quoted(label)).collect();
            if labels.is_empty() {
                "Connect a security key.".into()
            } else {
                format!("Connect one of these security keys: {}.", labels.join(", "))
            }
        }
        PromptKind::Notice { text } => clean(text),
        PromptKind::Confirm => "Do you approve this use of the key? (yes/no): ".into(),
    }
}
