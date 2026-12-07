use std::fmt;

use zeroize::Zeroizing;

use crate::requester::{Ancestor, Requester};
use crate::wire::{FormatError, Reader, Result, Writer};

pub const PROTOCOL_VERSION: u32 = 6;
pub(crate) const MAXIMUM_LIST_LENGTH: usize = 64;
pub(crate) const MAXIMUM_TEXT_LENGTH: usize = 1024;
pub(crate) const MAXIMUM_WINDOW_TEXT_LENGTH: usize = 32 * 1024;
pub(crate) const MAXIMUM_LIST_TEXT_LENGTH: usize = 4096;
pub(crate) const MAXIMUM_DETAILS: usize = 16;
pub(crate) const MAXIMUM_SUMMARY_LENGTH: usize = MAXIMUM_LIST_TEXT_LENGTH;
pub(crate) const MAXIMUM_LABEL_LENGTH: usize = 64;
pub(crate) const MAXIMUM_DETAIL_LENGTH: usize =
    (MAXIMUM_WINDOW_TEXT_LENGTH - MAXIMUM_SUMMARY_LENGTH) / MAXIMUM_DETAILS - MAXIMUM_LABEL_LENGTH;
pub(crate) const TRUNCATION_MARK: &str = "...";
const NUL: char = '\0';
const NUL_REPLACEMENT: &str = "?";
pub(crate) const MAXIMUM_PIN_LENGTH: usize = 255;

const DAEMON_HELLO: u8 = 1;
const DAEMON_PROMPT: u8 = 2;
const DAEMON_CLOSE: u8 = 3;
const DAEMON_DESCRIBE: u8 = 4;
const DAEMON_TICKET_USED: u8 = 5;
const DAEMON_DEVICE_MISSING: u8 = 6;
const DAEMON_QUEUED: u8 = 7;
const BROKER_HELLO: u8 = 16;
const BROKER_DESCRIPTION: u8 = 17;
const BROKER_ANSWER: u8 = 18;

const KIND_TOUCH: u8 = 1;
const KIND_PIN: u8 = 2;
const KIND_NO_DEVICE: u8 = 3;
const KIND_NOTICE: u8 = 4;
const KIND_CONFIRM: u8 = 5;
const KIND_SELECT: u8 = 6;

const PURPOSE_UNKNOWN: u8 = 0;
const PURPOSE_USER_AUTHENTICATION: u8 = 1;
const PURPOSE_SIGNATURE: u8 = 2;
const PURPOSE_MANAGEMENT: u8 = 3;

const ANSWER_APPROVED: u8 = 1;
const ANSWER_DENIED: u8 = 2;
const ANSWER_PIN: u8 = 3;
const ANSWER_CANCELLED: u8 = 4;
const ANSWER_UNAVAILABLE: u8 = 5;

const TYPICAL_MESSAGE_LENGTH: usize = 512;
const ABSENT: u8 = 0;
const PRESENT: u8 = 1;

const UNKNOWN_MESSAGE: FormatError = FormatError("the prompt message type isn't known");
const UNKNOWN_VARIANT: FormatError = FormatError("a prompt message field has an unknown value");
const TOO_LONG: FormatError = FormatError("a prompt message field is too long");
const TOO_MANY: FormatError = FormatError("a prompt message list is too long");

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyDescription {
    pub comment: String,
    pub fingerprint: String,
    pub algorithm: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Purpose {
    Unknown,
    UserAuthentication {
        user: String,
        host_key: Option<String>,
    },
    Signature {
        namespace: String,
    },
    Management {
        operation: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PromptKind {
    Touch,
    Select,
    Pin { retries: Option<u32> },
    NoDevice { labels: Vec<String> },
    Notice { text: String },
    Confirm,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prompt {
    pub id: u32,
    pub kind: PromptKind,
    pub key: KeyDescription,
    pub requester: Requester,
    pub purpose: Purpose,
    pub forwarded_via: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TicketUse {
    pub key: KeyDescription,
    pub requester: Requester,
    pub purpose: Purpose,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Description {
    pub id: u32,
    pub exe: Option<String>,
    pub display: bool,
    pub tty_ok: bool,
}

#[derive(Clone, PartialEq, Eq)]
pub enum Answer {
    Approved,
    Denied,
    Pin(Zeroizing<Vec<u8>>),
    Cancelled,
    Unavailable,
}

impl fmt::Debug for Answer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Approved => formatter.write_str("Approved"),
            Self::Denied => formatter.write_str("Denied"),
            Self::Pin(_) => formatter.write_str("Pin(..)"),
            Self::Cancelled => formatter.write_str("Cancelled"),
            Self::Unavailable => formatter.write_str("Unavailable"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DaemonMessage {
    Hello { version: u32 },
    Prompt(Box<Prompt>),
    Close { id: u32 },
    Describe { id: u32 },
    TicketUsed(Box<TicketUse>),
    DeviceMissing(Box<Prompt>),
    Queued(Box<Prompt>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrokerMessage {
    Hello { version: u32 },
    Description(Description),
    Answer { id: u32, answer: Answer },
}

fn prefix_length(text: &str, limit: usize) -> usize {
    (0..=limit.min(text.len()))
        .rev()
        .find(|&index| text.is_char_boundary(index))
        .unwrap_or_default()
}

fn bounded_length(text: &str, limit: usize) -> usize {
    if text.len() <= limit {
        text.len()
    } else {
        prefix_length(text, limit.saturating_sub(TRUNCATION_MARK.len())) + TRUNCATION_MARK.len()
    }
}

fn put_bounded_text(output: &mut Vec<u8>, text: &str, limit: usize) {
    if text.contains(NUL) {
        put_bounded_text(output, &text.replace(NUL, NUL_REPLACEMENT), limit);
        return;
    }
    if text.len() <= limit {
        output.put_str(text);
        return;
    }
    let prefix = &text[..prefix_length(text, limit.saturating_sub(TRUNCATION_MARK.len()))];
    let length = u32::try_from(prefix.len() + TRUNCATION_MARK.len())
        .expect("a bounded prompt text is short");
    output.put_u32(length);
    output.put_bytes(prefix.as_bytes());
    output.put_bytes(TRUNCATION_MARK.as_bytes());
}

fn put_text(output: &mut Vec<u8>, text: &str) {
    put_bounded_text(output, text, MAXIMUM_TEXT_LENGTH);
}

struct ListBudget {
    remaining: usize,
}

impl ListBudget {
    const fn new() -> Self {
        Self {
            remaining: MAXIMUM_LIST_TEXT_LENGTH,
        }
    }

    fn limit(&self) -> usize {
        self.remaining.min(MAXIMUM_TEXT_LENGTH)
    }

    fn take(&mut self, length: usize) -> Result<()> {
        self.remaining = self.remaining.checked_sub(length).ok_or(TOO_LONG)?;
        Ok(())
    }

    fn put(&mut self, output: &mut Vec<u8>, text: &str) {
        let limit = self.limit();
        self.remaining -= bounded_length(text, limit);
        put_bounded_text(output, text, limit);
    }
}

fn list_count<'a>(texts: impl Iterator<Item = &'a str>) -> usize {
    let mut budget = ListBudget::new();
    texts
        .take(MAXIMUM_LIST_LENGTH)
        .take_while(|text| {
            let fits = text.is_empty() || budget.limit() > TRUNCATION_MARK.len();
            if fits {
                budget.remaining -= bounded_length(text, budget.limit());
            }
            fits
        })
        .count()
}

fn put_optional_text(output: &mut Vec<u8>, text: Option<&str>) {
    match text {
        Some(text) => {
            output.put_u8(PRESENT);
            put_text(output, text);
        }
        None => output.put_u8(ABSENT),
    }
}

fn put_count(output: &mut Vec<u8>, count: usize) {
    output.put_u32(u32::try_from(count).expect("a prompt list is short"));
}

fn put_texts(output: &mut Vec<u8>, texts: &[String]) {
    let count = list_count(texts.iter().map(String::as_str));
    put_count(output, count);
    let mut budget = ListBudget::new();
    for text in &texts[..count] {
        budget.put(output, text);
    }
}

fn put_bool(output: &mut Vec<u8>, value: bool) {
    output.put_u8(u8::from(value));
}

fn put_key(output: &mut Vec<u8>, key: &KeyDescription) {
    put_text(output, &key.comment);
    put_text(output, &key.fingerprint);
    put_text(output, &key.algorithm);
}

fn put_requester(output: &mut Vec<u8>, requester: &Requester) {
    output.put_u32(requester.pid);
    output.put_u32(requester.uid);
    put_text(output, &requester.comm);
    put_texts(output, &requester.argv);
    let all_arguments_sent =
        list_count(requester.argv.iter().map(String::as_str)) == requester.argv.len();
    put_bool(output, requester.arguments_truncated || !all_arguments_sent);
    let count = list_count(
        requester
            .ancestors
            .iter()
            .map(|ancestor| ancestor.comm.as_str()),
    );
    put_count(output, count);
    let mut budget = ListBudget::new();
    for ancestor in &requester.ancestors[..count] {
        output.put_u32(ancestor.pid);
        budget.put(output, &ancestor.comm);
    }
    put_optional_text(output, requester.tty.as_deref());
}

fn put_purpose(output: &mut Vec<u8>, purpose: &Purpose) {
    match purpose {
        Purpose::Unknown => output.put_u8(PURPOSE_UNKNOWN),
        Purpose::UserAuthentication { user, host_key } => {
            output.put_u8(PURPOSE_USER_AUTHENTICATION);
            put_text(output, user);
            put_optional_text(output, host_key.as_deref());
        }
        Purpose::Signature { namespace } => {
            output.put_u8(PURPOSE_SIGNATURE);
            put_text(output, namespace);
        }
        Purpose::Management { operation } => {
            output.put_u8(PURPOSE_MANAGEMENT);
            put_text(output, operation);
        }
    }
}

fn put_kind(output: &mut Vec<u8>, kind: &PromptKind) {
    match kind {
        PromptKind::Touch => output.put_u8(KIND_TOUCH),
        PromptKind::Select => output.put_u8(KIND_SELECT),
        PromptKind::Confirm => output.put_u8(KIND_CONFIRM),
        PromptKind::Pin { retries } => {
            output.put_u8(KIND_PIN);
            match retries {
                Some(retries) => {
                    output.put_u8(PRESENT);
                    output.put_u32(*retries);
                }
                None => output.put_u8(ABSENT),
            }
        }
        PromptKind::NoDevice { labels } => {
            output.put_u8(KIND_NO_DEVICE);
            put_texts(output, labels);
        }
        PromptKind::Notice { text } => {
            output.put_u8(KIND_NOTICE);
            put_text(output, text);
        }
    }
}

fn text(reader: &mut Reader<'_>) -> Result<String> {
    let text = reader.str()?;
    if text.len() > MAXIMUM_TEXT_LENGTH {
        return Err(TOO_LONG);
    }
    Ok(text.to_owned())
}

fn present(reader: &mut Reader<'_>) -> Result<bool> {
    match reader.u8()? {
        ABSENT => Ok(false),
        PRESENT => Ok(true),
        _ => Err(UNKNOWN_VARIANT),
    }
}

fn optional_text(reader: &mut Reader<'_>) -> Result<Option<String>> {
    present(reader)?.then(|| text(reader)).transpose()
}

fn count(reader: &mut Reader<'_>) -> Result<usize> {
    let count = usize::try_from(reader.u32()?).map_err(|_| TOO_MANY)?;
    if count > MAXIMUM_LIST_LENGTH {
        return Err(TOO_MANY);
    }
    Ok(count)
}

fn listed_text(reader: &mut Reader<'_>, budget: &mut ListBudget) -> Result<String> {
    let text = text(reader)?;
    budget.take(text.len())?;
    Ok(text)
}

fn texts(reader: &mut Reader<'_>) -> Result<Vec<String>> {
    let mut budget = ListBudget::new();
    (0..count(reader)?)
        .map(|_| listed_text(reader, &mut budget))
        .collect()
}

fn key(reader: &mut Reader<'_>) -> Result<KeyDescription> {
    Ok(KeyDescription {
        comment: text(reader)?,
        fingerprint: text(reader)?,
        algorithm: text(reader)?,
    })
}

fn requester(reader: &mut Reader<'_>) -> Result<Requester> {
    let pid = reader.u32()?;
    let uid = reader.u32()?;
    let comm = text(reader)?;
    let argv = texts(reader)?;
    let arguments_truncated = present(reader)?;
    let mut budget = ListBudget::new();
    let ancestors = (0..count(reader)?)
        .map(|_| {
            Ok(Ancestor {
                pid: reader.u32()?,
                comm: listed_text(reader, &mut budget)?,
            })
        })
        .collect::<Result<_>>()?;
    let tty = optional_text(reader)?;
    Ok(Requester {
        pid,
        uid,
        comm,
        argv,
        arguments_truncated,
        ancestors,
        tty,
    })
}

fn purpose(reader: &mut Reader<'_>) -> Result<Purpose> {
    match reader.u8()? {
        PURPOSE_UNKNOWN => Ok(Purpose::Unknown),
        PURPOSE_USER_AUTHENTICATION => Ok(Purpose::UserAuthentication {
            user: text(reader)?,
            host_key: optional_text(reader)?,
        }),
        PURPOSE_SIGNATURE => Ok(Purpose::Signature {
            namespace: text(reader)?,
        }),
        PURPOSE_MANAGEMENT => Ok(Purpose::Management {
            operation: text(reader)?,
        }),
        _ => Err(UNKNOWN_VARIANT),
    }
}

fn kind(reader: &mut Reader<'_>) -> Result<PromptKind> {
    match reader.u8()? {
        KIND_TOUCH => Ok(PromptKind::Touch),
        KIND_SELECT => Ok(PromptKind::Select),
        KIND_CONFIRM => Ok(PromptKind::Confirm),
        KIND_PIN => Ok(PromptKind::Pin {
            retries: present(reader)?.then(|| reader.u32()).transpose()?,
        }),
        KIND_NO_DEVICE => Ok(PromptKind::NoDevice {
            labels: texts(reader)?,
        }),
        KIND_NOTICE => Ok(PromptKind::Notice {
            text: text(reader)?,
        }),
        _ => Err(UNKNOWN_VARIANT),
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Detail {
    pub label: String,
    pub value: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WindowText {
    pub summary: String,
    pub details: Vec<Detail>,
}

impl WindowText {
    fn length(&self) -> usize {
        self.details
            .iter()
            .map(|detail| detail.label.len() + detail.value.len())
            .sum::<usize>()
            + self.summary.len()
    }
}

fn bounded_string(reader: &mut Reader<'_>, limit: usize) -> Result<String> {
    let text = reader.str()?;
    if text.len() > limit {
        return Err(TOO_LONG);
    }
    Ok(text.to_owned())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowRequest {
    pub id: u32,
    pub kind: PromptKind,
    pub text: WindowText,
}

impl WindowRequest {
    pub fn encode(&self) -> Vec<u8> {
        let length = self.text.length().min(MAXIMUM_WINDOW_TEXT_LENGTH);
        let mut output = Vec::with_capacity(TYPICAL_MESSAGE_LENGTH + length);
        output.put_u32(self.id);
        put_kind(&mut output, &self.kind);
        let count = self.text.details.len().min(MAXIMUM_DETAILS);
        output.put_u32(u32::try_from(count).expect("the number of details is bounded"));
        put_bounded_text(&mut output, &self.text.summary, MAXIMUM_SUMMARY_LENGTH);
        for detail in self.text.details.iter().take(MAXIMUM_DETAILS) {
            put_bounded_text(&mut output, &detail.label, MAXIMUM_LABEL_LENGTH);
            put_bounded_text(&mut output, &detail.value, MAXIMUM_DETAIL_LENGTH);
        }
        output
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(bytes);
        let id = reader.u32()?;
        let kind = kind(&mut reader)?;
        let count = usize::try_from(reader.u32()?).map_err(|_| TOO_MANY)?;
        if count > MAXIMUM_DETAILS {
            return Err(TOO_MANY);
        }
        let summary = bounded_string(&mut reader, MAXIMUM_SUMMARY_LENGTH)?;
        let mut details = Vec::with_capacity(count);
        for _ in 0..count {
            let label = bounded_string(&mut reader, MAXIMUM_LABEL_LENGTH)?;
            let value = bounded_string(&mut reader, MAXIMUM_DETAIL_LENGTH)?;
            details.push(Detail { label, value });
        }
        reader.finish()?;
        Ok(Self {
            id,
            kind,
            text: WindowText { summary, details },
        })
    }
}

fn put_notice_prompt(output: &mut Vec<u8>, prompt: &Prompt) {
    put_kind(output, &prompt.kind);
    put_key(output, &prompt.key);
    put_requester(output, &prompt.requester);
    put_purpose(output, &prompt.purpose);
    put_texts(output, &prompt.forwarded_via);
}

fn notice_prompt(reader: &mut Reader<'_>) -> Result<Prompt> {
    Ok(Prompt {
        id: 0,
        kind: kind(reader)?,
        key: key(reader)?,
        requester: requester(reader)?,
        purpose: purpose(reader)?,
        forwarded_via: texts(reader)?,
    })
}

impl DaemonMessage {
    pub fn encode(&self) -> Vec<u8> {
        let mut output = Vec::with_capacity(TYPICAL_MESSAGE_LENGTH);
        match self {
            Self::Hello { version } => {
                output.put_u8(DAEMON_HELLO);
                output.put_u32(*version);
            }
            Self::Prompt(prompt) => {
                output.put_u8(DAEMON_PROMPT);
                output.put_u32(prompt.id);
                put_kind(&mut output, &prompt.kind);
                put_key(&mut output, &prompt.key);
                put_requester(&mut output, &prompt.requester);
                put_purpose(&mut output, &prompt.purpose);
                put_texts(&mut output, &prompt.forwarded_via);
            }
            Self::Close { id } => {
                output.put_u8(DAEMON_CLOSE);
                output.put_u32(*id);
            }
            Self::Describe { id } => {
                output.put_u8(DAEMON_DESCRIBE);
                output.put_u32(*id);
            }
            Self::TicketUsed(ticket) => {
                output.put_u8(DAEMON_TICKET_USED);
                put_key(&mut output, &ticket.key);
                put_requester(&mut output, &ticket.requester);
                put_purpose(&mut output, &ticket.purpose);
            }
            Self::DeviceMissing(prompt) => {
                output.put_u8(DAEMON_DEVICE_MISSING);
                put_notice_prompt(&mut output, prompt);
            }
            Self::Queued(prompt) => {
                output.put_u8(DAEMON_QUEUED);
                put_notice_prompt(&mut output, prompt);
            }
        }
        output
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(bytes);
        let message = match reader.u8()? {
            DAEMON_HELLO => Self::Hello {
                version: reader.u32()?,
            },
            DAEMON_PROMPT => Self::Prompt(Box::new(Prompt {
                id: reader.u32()?,
                kind: kind(&mut reader)?,
                key: key(&mut reader)?,
                requester: requester(&mut reader)?,
                purpose: purpose(&mut reader)?,
                forwarded_via: texts(&mut reader)?,
            })),
            DAEMON_CLOSE => Self::Close { id: reader.u32()? },
            DAEMON_DESCRIBE => Self::Describe { id: reader.u32()? },
            DAEMON_TICKET_USED => Self::TicketUsed(Box::new(TicketUse {
                key: key(&mut reader)?,
                requester: requester(&mut reader)?,
                purpose: purpose(&mut reader)?,
            })),
            DAEMON_DEVICE_MISSING => Self::DeviceMissing(Box::new(notice_prompt(&mut reader)?)),
            DAEMON_QUEUED => Self::Queued(Box::new(notice_prompt(&mut reader)?)),
            _ => return Err(UNKNOWN_MESSAGE),
        };
        reader.finish()?;
        Ok(message)
    }
}

impl BrokerMessage {
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut output = Zeroizing::new(Vec::with_capacity(self.encoded_length()));
        match self {
            Self::Hello { version } => {
                output.put_u8(BROKER_HELLO);
                output.put_u32(*version);
            }
            Self::Description(description) => {
                output.put_u8(BROKER_DESCRIPTION);
                output.put_u32(description.id);
                put_optional_text(&mut output, description.exe.as_deref());
                put_bool(&mut output, description.display);
                put_bool(&mut output, description.tty_ok);
            }
            Self::Answer { id, answer } => {
                output.put_u8(BROKER_ANSWER);
                output.put_u32(*id);
                match answer {
                    Answer::Approved => output.put_u8(ANSWER_APPROVED),
                    Answer::Denied => output.put_u8(ANSWER_DENIED),
                    Answer::Pin(pin) => {
                        output.put_u8(ANSWER_PIN);
                        output.put_string(pin);
                    }
                    Answer::Cancelled => output.put_u8(ANSWER_CANCELLED),
                    Answer::Unavailable => output.put_u8(ANSWER_UNAVAILABLE),
                }
            }
        }
        output
    }

    fn encoded_length(&self) -> usize {
        const FIXED_FIELDS_LENGTH: usize = 16;
        FIXED_FIELDS_LENGTH
            + match self {
                Self::Description(Description { exe: Some(exe), .. }) => exe.len(),
                Self::Answer {
                    answer: Answer::Pin(pin),
                    ..
                } => pin.len(),
                _ => 0,
            }
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(bytes);
        let message = match reader.u8()? {
            BROKER_HELLO => Self::Hello {
                version: reader.u32()?,
            },
            BROKER_DESCRIPTION => Self::Description(Description {
                id: reader.u32()?,
                exe: optional_text(&mut reader)?,
                display: present(&mut reader)?,
                tty_ok: present(&mut reader)?,
            }),
            BROKER_ANSWER => Self::Answer {
                id: reader.u32()?,
                answer: match reader.u8()? {
                    ANSWER_APPROVED => Answer::Approved,
                    ANSWER_DENIED => Answer::Denied,
                    ANSWER_PIN => {
                        let pin = reader.string()?;
                        if pin.len() > MAXIMUM_PIN_LENGTH {
                            return Err(TOO_LONG);
                        }
                        let mut copy = Zeroizing::new(Vec::with_capacity(pin.len()));
                        copy.extend_from_slice(pin);
                        Answer::Pin(copy)
                    }
                    ANSWER_CANCELLED => Answer::Cancelled,
                    ANSWER_UNAVAILABLE => Answer::Unavailable,
                    _ => return Err(UNKNOWN_VARIANT),
                },
            },
            _ => return Err(UNKNOWN_MESSAGE),
        };
        reader.finish()?;
        Ok(message)
    }
}
