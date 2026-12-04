use std::fs::{self, File};
use std::io::Read as _;
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};

use crate::prompt::protocol::Description;
use crate::requester::{ProcessStat, is_alive, tty_name};

const MAXIMUM_ENVIRONMENT_LENGTH: u64 = 256 * 1024;
const MAXIMUM_FDINFO_LENGTH: u64 = 4096;
const DISPLAY_VARIABLES: [&[u8]; 2] = [b"WAYLAND_DISPLAY=", b"DISPLAY="];

pub fn pidfd_pid(pidfd: &OwnedFd) -> Option<u32> {
    let mut fdinfo = String::new();
    File::open(format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd()))
        .ok()?
        .take(MAXIMUM_FDINFO_LENGTH)
        .read_to_string(&mut fdinfo)
        .ok()?;
    fdinfo
        .lines()
        .find_map(|line| line.strip_prefix("Pid:"))
        .and_then(|pid| pid.trim().parse::<i64>().ok())
        .and_then(|pid| u32::try_from(pid).ok())
        .filter(|pid| *pid > 0)
}

pub fn environment_has_display(pid: u32) -> bool {
    let mut environment = Vec::new();
    let Ok(file) = File::open(format!("/proc/{pid}/environ")) else {
        return false;
    };
    if file
        .take(MAXIMUM_ENVIRONMENT_LENGTH)
        .read_to_end(&mut environment)
        .is_err()
    {
        return false;
    }
    environment.split(|byte| *byte == 0).any(|entry| {
        DISPLAY_VARIABLES.iter().any(|name| {
            entry
                .strip_prefix(*name)
                .is_some_and(|value| !value.is_empty())
        })
    })
}

pub fn terminal_is_ours(path: &str) -> bool {
    let uid = rustix::process::getuid().as_raw();
    fs::metadata(path)
        .is_ok_and(|metadata| metadata.file_type().is_char_device() && metadata.uid() == uid)
}

pub fn describe(id: u32, pidfd: &OwnedFd) -> Description {
    let unknown = Description {
        id,
        exe: None,
        display: false,
        tty_ok: false,
    };
    let Some(pid) = pidfd_pid(pidfd) else {
        return unknown;
    };
    let exe = fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .and_then(|path| path.to_str().map(str::to_owned));
    let display = environment_has_display(pid);
    let tty_ok = ProcessStat::read(pid)
        .ok()
        .and_then(|stat| tty_name(stat.tty))
        .is_some_and(|path| terminal_is_ours(&path));
    if !is_alive(pidfd) {
        return unknown;
    }
    Description {
        id,
        exe,
        display,
        tty_ok,
    }
}
