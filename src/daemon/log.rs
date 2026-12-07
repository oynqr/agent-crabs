use std::fmt::{self, Write as _};
use std::io::{self, Write as _};
use std::sync::atomic::{AtomicU8, Ordering};

use crate::keyfile::is_hidden;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Error = 3,
    Warning = 4,
    Notice = 5,
    Info = 6,
    Debug = 7,
}

impl Level {
    pub(crate) fn from_name(name: &str) -> Option<Self> {
        match name {
            "error" => Some(Self::Error),
            "warning" => Some(Self::Warning),
            "notice" => Some(Self::Notice),
            "info" => Some(Self::Info),
            "debug" => Some(Self::Debug),
            _ => None,
        }
    }

    const fn priority(self) -> u8 {
        self as u8
    }
}

static MAXIMUM_LEVEL: AtomicU8 = AtomicU8::new(Level::Info.priority());

pub(crate) fn set_level(level: Level) {
    MAXIMUM_LEVEL.store(level.priority(), Ordering::Relaxed);
}

fn is_enabled(level: Level) -> bool {
    level.priority() <= MAXIMUM_LEVEL.load(Ordering::Relaxed)
}

struct Sanitizer<'a>(&'a mut String);

impl fmt::Write for Sanitizer<'_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        for character in text.chars() {
            self.0
                .push(if is_hidden(character) { '?' } else { character });
        }
        Ok(())
    }
}

pub(crate) fn journal_line(level: Level, arguments: fmt::Arguments<'_>) -> String {
    let mut line = format!("<{}>", level.priority());
    let _ = Sanitizer(&mut line).write_fmt(arguments);
    line.push('\n');
    line
}

pub fn write(level: Level, arguments: fmt::Arguments<'_>) {
    if is_enabled(level) {
        let _ = io::stderr()
            .lock()
            .write_all(journal_line(level, arguments).as_bytes());
    }
}

pub fn error(arguments: fmt::Arguments<'_>) {
    write(Level::Error, arguments);
}

pub(crate) fn warning(arguments: fmt::Arguments<'_>) {
    write(Level::Warning, arguments);
}

pub fn notice(arguments: fmt::Arguments<'_>) {
    write(Level::Notice, arguments);
}

pub fn info(arguments: fmt::Arguments<'_>) {
    write(Level::Info, arguments);
}

pub fn debug(arguments: fmt::Arguments<'_>) {
    write(Level::Debug, arguments);
}
