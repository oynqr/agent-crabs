use std::fs::File;
use std::io::{self, Read as _};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use nix::sys::socket::getsockopt;
use nix::sys::socket::sockopt::PeerPidfd;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::process::{Pid, PidfdFlags, pidfd_open};

pub const MAXIMUM_ANCESTORS: usize = 4;
pub const MAXIMUM_ARGUMENTS: usize = 32;
pub const MAXIMUM_ARGUMENT_LENGTH: usize = 256;
const MAXIMUM_COMM_LENGTH: usize = 64;
const MAXIMUM_CMDLINE_LENGTH: u64 = 8192;
const MAXIMUM_STAT_LENGTH: usize = 4096;
const UNKNOWN_PID: u32 = 0;
const NO_TERMINAL: u32 = 0;
const INIT_PID: u32 = 1;
const STAT_FIELDS_BETWEEN_TPGID_AND_START_TIME: usize = 13;
const MINOR_LOW_BITS: u32 = 0xff;
const MAJOR_BITS: u32 = 0xfff;
const MAJOR_SHIFT: u32 = 8;
const MINOR_HIGH_SHIFT: u32 = 12;
const MINOR_HIGH_BITS: u32 = 0xfff00;
const PTY_FIRST_MAJOR: u32 = 136;
const PTY_LAST_MAJOR: u32 = 143;
const PTY_MINORS_PER_MAJOR: u32 = 256;
const CONSOLE_MAJOR: u32 = 4;
const SERIAL_FIRST_MINOR: u32 = 64;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ancestor {
    pub pid: u32,
    pub comm: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Requester {
    pub pid: u32,
    pub uid: u32,
    pub comm: String,
    pub argv: Vec<String>,
    pub arguments_truncated: bool,
    pub ancestors: Vec<Ancestor>,
    pub tty: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProcessStat {
    pub ppid: u32,
    pub process_group: i32,
    pub session: i32,
    pub tty: u32,
    pub terminal_process_group: i32,
    pub start_time: u64,
}

impl ProcessStat {
    pub fn parse(stat: &str) -> Option<Self> {
        Self::parse_with_comm(stat).map(|(parsed, _)| parsed)
    }

    pub fn parse_with_comm(stat: &str) -> Option<(Self, &str)> {
        let (head, fields) = stat.rsplit_once(')')?;
        let (_, comm) = head.split_once('(')?;
        let mut fields = fields.split_ascii_whitespace();
        fields.next()?;
        let ppid = fields.next()?.parse().ok()?;
        let process_group = fields.next()?.parse().ok()?;
        let session = fields.next()?.parse().ok()?;
        let tty = fields.next()?.parse().ok()?;
        let terminal_process_group = fields.next()?.parse().ok()?;
        let start_time = fields
            .nth(STAT_FIELDS_BETWEEN_TPGID_AND_START_TIME)?
            .parse()
            .ok()?;
        Some((
            Self {
                ppid,
                process_group,
                session,
                tty,
                terminal_process_group,
                start_time,
            },
            comm,
        ))
    }

    pub fn read(pid: u32) -> io::Result<Self> {
        read_stat(pid).map(|(stat, _)| stat)
    }
}

fn read_stat(pid: u32) -> io::Result<(ProcessStat, String)> {
    let mut buffer = [0; MAXIMUM_STAT_LENGTH];
    let length = read_into(&format!("/proc/{pid}/stat"), &mut buffer)?;
    let stat = String::from_utf8_lossy(&buffer[..length]);
    let (parsed, comm) = ProcessStat::parse_with_comm(&stat).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "the process status has an unknown format",
        )
    })?;
    Ok((parsed, comm.chars().take(MAXIMUM_COMM_LENGTH).collect()))
}

pub fn tty_name(tty: u32) -> Option<String> {
    if tty == NO_TERMINAL {
        return None;
    }
    let major = (tty >> MAJOR_SHIFT) & MAJOR_BITS;
    let minor = (tty & MINOR_LOW_BITS) | ((tty >> MINOR_HIGH_SHIFT) & MINOR_HIGH_BITS);
    Some(match major {
        PTY_FIRST_MAJOR..=PTY_LAST_MAJOR => {
            format!(
                "/dev/pts/{}",
                (major - PTY_FIRST_MAJOR) * PTY_MINORS_PER_MAJOR + minor
            )
        }
        CONSOLE_MAJOR if minor < SERIAL_FIRST_MINOR => format!("/dev/tty{minor}"),
        CONSOLE_MAJOR => format!("/dev/ttyS{}", minor - SERIAL_FIRST_MINOR),
        _ => format!("device {major}:{minor}"),
    })
}

pub fn arguments(cmdline: &[u8]) -> Vec<String> {
    let cmdline = cmdline.strip_suffix(&[0]).unwrap_or(cmdline);
    if cmdline.is_empty() {
        return Vec::new();
    }
    cmdline
        .split(|byte| *byte == 0)
        .take(MAXIMUM_ARGUMENTS)
        .map(|argument| {
            String::from_utf8_lossy(argument)
                .chars()
                .take(MAXIMUM_ARGUMENT_LENGTH)
                .collect()
        })
        .collect()
}

pub fn arguments_are_truncated(cmdline: &[u8], read_limit_reached: bool) -> bool {
    let cmdline = cmdline.strip_suffix(&[0]).unwrap_or(cmdline);
    read_limit_reached
        || cmdline.split(|byte| *byte == 0).count() > MAXIMUM_ARGUMENTS
        || cmdline
            .split(|byte| *byte == 0)
            .take(MAXIMUM_ARGUMENTS)
            .any(|argument| {
                String::from_utf8_lossy(argument).chars().count() > MAXIMUM_ARGUMENT_LENGTH
            })
}

fn read_limited(path: &str, limit: u64) -> io::Result<Vec<u8>> {
    let mut contents = Vec::new();
    File::open(path)?.take(limit).read_to_end(&mut contents)?;
    Ok(contents)
}

pub fn read_into(path: &str, buffer: &mut [u8]) -> io::Result<usize> {
    let mut file = File::open(path)?;
    let mut filled = 0;
    while filled < buffer.len() {
        match file.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(count) => filled += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(filled)
}

fn read_comm(pid: u32) -> io::Result<String> {
    let mut buffer = [0; MAXIMUM_STAT_LENGTH];
    let length = read_into(&format!("/proc/{pid}/comm"), &mut buffer)?;
    Ok(String::from_utf8_lossy(&buffer[..length])
        .trim_end_matches('\n')
        .chars()
        .take(MAXIMUM_COMM_LENGTH)
        .collect())
}

pub fn is_alive(pidfd: impl AsFd) -> bool {
    let mut descriptors = [PollFd::new(&pidfd, PollFlags::IN)];
    let no_wait = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    matches!(poll(&mut descriptors, Some(&no_wait)), Ok(0))
}

fn is_parent_of(parent: u32, child: u32, child_pidfd: &OwnedFd) -> bool {
    ProcessStat::read(child).is_ok_and(|stat| stat.ppid == parent) && is_alive(child_pidfd)
}

fn ancestors(requester: u32, requester_pidfd: OwnedFd, mut parent: u32) -> Vec<Ancestor> {
    let mut ancestors = Vec::new();
    let mut child = requester;
    let mut child_pidfd = requester_pidfd;
    while ancestors.len() < MAXIMUM_ANCESTORS && parent > INIT_PID {
        let Some(pid) = i32::try_from(parent).ok().and_then(Pid::from_raw) else {
            break;
        };
        let Ok(pidfd) = pidfd_open(pid, PidfdFlags::empty()) else {
            break;
        };
        if !is_parent_of(parent, child, &child_pidfd) {
            break;
        }
        let Ok((stat, comm)) = read_stat(parent) else {
            break;
        };
        if !is_alive(&pidfd) {
            break;
        }
        ancestors.push(Ancestor { pid: parent, comm });
        child = parent;
        child_pidfd = pidfd;
        parent = stat.ppid;
    }
    ancestors
}

impl Requester {
    pub fn basic(pid: u32, uid: u32) -> Self {
        let comm = if pid == UNKNOWN_PID {
            String::new()
        } else {
            read_comm(pid).unwrap_or_default()
        };
        Self {
            pid,
            uid,
            comm,
            ..Self::default()
        }
    }

    pub fn describe(pid: u32, uid: u32, client: Option<BorrowedFd<'_>>) -> Self {
        Self::describe_with_pidfd(pid, uid, client).0
    }

    pub fn describe_with_pidfd(
        pid: u32,
        uid: u32,
        client: Option<BorrowedFd<'_>>,
    ) -> (Self, Option<OwnedFd>) {
        let unknown = (
            Self {
                pid,
                uid,
                ..Self::default()
            },
            None,
        );
        if pid == UNKNOWN_PID {
            return unknown;
        }
        let Some(pidfd) = client.and_then(|client| getsockopt(&client, PeerPidfd).ok()) else {
            return unknown;
        };
        let Ok((stat, comm)) = read_stat(pid) else {
            return unknown;
        };
        let cmdline = read_limited(&format!("/proc/{pid}/cmdline"), MAXIMUM_CMDLINE_LENGTH)
            .unwrap_or_default();
        let read_limit_reached =
            u64::try_from(cmdline.len()).is_ok_and(|length| length >= MAXIMUM_CMDLINE_LENGTH);
        let argv = arguments(&cmdline);
        let arguments_truncated = arguments_are_truncated(&cmdline, read_limit_reached);
        if !is_alive(&pidfd) {
            return unknown;
        }
        let kept = pidfd.try_clone().ok();
        let requester = Self {
            pid,
            uid,
            comm,
            argv,
            arguments_truncated,
            ancestors: ancestors(pid, pidfd, stat.ppid),
            tty: tty_name(stat.tty),
        };
        (requester, kept)
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixStream;
    use std::process::Command;

    use super::*;

    #[test]
    fn process_status_lines_are_parsed() {
        let line = "4242 (a) b (c)) S 17 4242 4000 34819 4242 4194560 1 2 3 4 5 6 7 8 20 0 1 0 987654 1000 10";
        assert_eq!(
            ProcessStat::parse(line),
            Some(ProcessStat {
                ppid: 17,
                process_group: 4242,
                session: 4000,
                tty: 34819,
                terminal_process_group: 4242,
                start_time: 987_654,
            })
        );
        assert_eq!(
            ProcessStat::parse_with_comm(line).map(|(_, comm)| comm),
            Some("a) b (c)")
        );
        assert_eq!(ProcessStat::parse("4242 (short) S 1 2"), None);
        assert_eq!(ProcessStat::parse("no parenthesis"), None);
    }

    fn device(major: u32, minor: u32) -> u32 {
        (major << MAJOR_SHIFT)
            | (minor & MINOR_LOW_BITS)
            | ((minor & MINOR_HIGH_BITS) << MINOR_HIGH_SHIFT)
    }

    #[test]
    fn terminal_numbers_are_named() {
        assert_eq!(tty_name(0), None);
        assert_eq!(tty_name(device(136, 3)).as_deref(), Some("/dev/pts/3"));
        assert_eq!(tty_name(device(137, 44)).as_deref(), Some("/dev/pts/300"));
        assert_eq!(tty_name(device(136, 256)).as_deref(), Some("/dev/pts/256"));
        assert_eq!(tty_name(device(4, 1)).as_deref(), Some("/dev/tty1"));
        assert_eq!(tty_name(device(4, 64)).as_deref(), Some("/dev/ttyS0"));
        assert_eq!(tty_name(device(8, 0)).as_deref(), Some("device 8:0"));
    }

    #[test]
    fn command_lines_are_split_and_limited() {
        assert_eq!(arguments(b"ssh\0-v\0host\0"), ["ssh", "-v", "host"]);
        assert_eq!(arguments(b"no nul"), ["no nul"]);
        assert_eq!(arguments(b""), Vec::<String>::new());
        assert_eq!(arguments(b"a\0\0b\0"), ["a", "", "b"]);
        let many = b"x\0".repeat(MAXIMUM_ARGUMENTS * 2);
        assert_eq!(arguments(&many).len(), MAXIMUM_ARGUMENTS);
        let long = vec![b'y'; MAXIMUM_ARGUMENT_LENGTH * 2];
        assert_eq!(arguments(&long)[0].len(), MAXIMUM_ARGUMENT_LENGTH);
        assert_eq!(arguments(b"\xff\0"), ["\u{fffd}"]);
        assert!(!arguments_are_truncated(b"ssh\0-v\0host\0", false));
        assert!(arguments_are_truncated(b"ssh\0", true));
        assert!(arguments_are_truncated(&many, false));
        assert!(arguments_are_truncated(&long, false));
        let exact = b"x\0".repeat(MAXIMUM_ARGUMENTS);
        assert!(!arguments_are_truncated(&exact, false));
        let wide = "\u{e9}".repeat(MAXIMUM_ARGUMENT_LENGTH);
        assert!(!arguments_are_truncated(wide.as_bytes(), false));
    }

    #[test]
    fn the_peer_of_a_socket_is_described() {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let pid = std::process::id();
        let uid = rustix::process::getuid().as_raw();
        let requester = Requester::describe(pid, uid, Some(theirs.as_fd()));
        assert_eq!(requester.pid, pid);
        assert_eq!(requester.comm, read_comm(pid).unwrap());
        let own_cmdline = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap();
        assert_eq!(requester.argv, arguments(&own_cmdline));
        assert!(requester.ancestors.len() <= MAXIMUM_ANCESTORS);
        let stat = ProcessStat::read(pid).unwrap();
        assert_eq!(requester.tty, tty_name(stat.tty));
        assert!(!requester.arguments_truncated);
        if stat.ppid > INIT_PID {
            let parent = requester.ancestors.first().unwrap();
            assert_eq!(parent.pid, stat.ppid);
            assert_eq!(parent.comm, read_comm(stat.ppid).unwrap());
        }
        drop(ours);
        assert_eq!(
            Requester::describe(0, uid, None),
            Requester {
                uid,
                ..Requester::default()
            }
        );
    }

    #[test]
    fn a_peer_that_ended_is_unknown() {
        let directory =
            std::env::temp_dir().join(format!("agent-crabs-requester-peer-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        let socket = directory.join("agent.sock");
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let mut child = Command::new("ssh-add")
            .arg("-l")
            .env("SSH_AUTH_SOCK", &socket)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let (stream, _) = listener.accept().unwrap();
        let mut request = [0; 4];
        std::io::Read::read_exact(&mut &stream, &mut request).unwrap();
        let pid = child.id();
        let uid = rustix::process::getuid().as_raw();
        let alive = Requester::describe(pid, uid, Some(stream.as_fd()));
        assert_eq!(alive.comm, "ssh-add");
        assert_eq!(alive.argv, ["ssh-add", "-l"]);
        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(
            Requester::describe(pid, uid, Some(stream.as_fd())),
            Requester {
                pid,
                uid,
                ..Requester::default()
            }
        );
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn ended_processes_are_not_alive() {
        let mut child = Command::new("sleep").arg("60").spawn().unwrap();
        let pid = Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap();
        let pidfd = pidfd_open(pid, PidfdFlags::empty()).unwrap();
        assert!(is_alive(&pidfd));
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(!is_alive(&pidfd));
    }
}
