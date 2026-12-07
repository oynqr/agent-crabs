use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};

use super::device::Transport;
use super::hid::{PACKET_SIZE, Packet};

pub(crate) const SYSFS_HIDRAW: &str = "/sys/class/hidraw";
pub(crate) const DEVICE_DIRECTORY: &str = "/dev";
const FIDO_USAGE_PAGE: u32 = 0xf1d0;
const CTAPHID_USAGE: u32 = 0x01;
const LONG_ITEM: u8 = 0xfe;
const ITEM_TYPE_GLOBAL: u8 = 1;
const ITEM_TYPE_LOCAL: u8 = 2;
const TAG_USAGE_PAGE: u8 = 0;
const TAG_USAGE: u8 = 0;
const EXTENDED_USAGE_SIZE: usize = 4;
const REPORT_ID: u8 = 0;
const MAXIMUM_NAME_LENGTH: usize = 128;

pub(crate) fn is_fido_descriptor(descriptor: &[u8]) -> bool {
    let mut usage_page = 0;
    let mut index = 0;
    while index < descriptor.len() {
        let prefix = descriptor[index];
        if prefix == LONG_ITEM {
            let Some(&size) = descriptor.get(index + 1) else {
                return false;
            };
            index += 3 + usize::from(size);
            continue;
        }
        let size = match prefix & 0x03 {
            3 => 4,
            size => usize::from(size),
        };
        let Some(data) = descriptor.get(index + 1..index + 1 + size) else {
            return false;
        };
        let value = data
            .iter()
            .rev()
            .fold(0_u32, |value, byte| (value << 8) | u32::from(*byte));
        let item_type = (prefix >> 2) & 0x03;
        let tag = prefix >> 4;
        if item_type == ITEM_TYPE_GLOBAL && tag == TAG_USAGE_PAGE {
            usage_page = value;
        } else if item_type == ITEM_TYPE_LOCAL && tag == TAG_USAGE {
            let (page, usage) = if size == EXTENDED_USAGE_SIZE {
                (value >> 16, value & 0xffff)
            } else {
                (usage_page, value)
            };
            if page == FIDO_USAGE_PAGE && usage == CTAPHID_USAGE {
                return true;
            }
        }
        index += 1 + size;
    }
    false
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceEntry {
    pub path: PathBuf,
    pub name: String,
    pub(crate) vendor: u16,
    pub(crate) product: u16,
}

fn parse_uevent(text: &str) -> (String, u16, u16) {
    let mut name = String::new();
    let mut vendor = 0;
    let mut product = 0;
    for line in text.lines() {
        if let Some(value) = line.strip_prefix("HID_NAME=") {
            name = value
                .chars()
                .filter(|character| !character.is_control())
                .take(MAXIMUM_NAME_LENGTH)
                .collect();
        } else if let Some(value) = line.strip_prefix("HID_ID=") {
            let mut parts = value.split(':').skip(1);
            let mut next_id = || {
                parts
                    .next()
                    .and_then(|part| u32::from_str_radix(part, 16).ok())
                    .and_then(|id| u16::try_from(id).ok())
                    .unwrap_or(0)
            };
            vendor = next_id();
            product = next_id();
        }
    }
    (name, vendor, product)
}

pub(crate) fn enumerate_in(sysfs: &Path, devices: &Path) -> io::Result<Vec<DeviceEntry>> {
    let mut entries = Vec::new();
    let directory = match fs::read_dir(sysfs) {
        Ok(directory) => directory,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(entries),
        Err(error) => return Err(error),
    };
    for entry in directory {
        let entry = entry?;
        let device = entry.path().join("device");
        let Ok(descriptor) = fs::read(device.join("report_descriptor")) else {
            continue;
        };
        if !is_fido_descriptor(&descriptor) {
            continue;
        }
        let uevent = fs::read_to_string(device.join("uevent")).unwrap_or_default();
        let (name, vendor, product) = parse_uevent(&uevent);
        entries.push(DeviceEntry {
            path: devices.join(entry.file_name()),
            name,
            vendor,
            product,
        });
    }
    entries.sort_by(|left, right| left.path.cmp(&right.path));
    Ok(entries)
}

pub fn enumerate() -> io::Result<Vec<DeviceEntry>> {
    enumerate_in(Path::new(SYSFS_HIDRAW), Path::new(DEVICE_DIRECTORY))
}

#[derive(Debug)]
pub struct HidrawTransport {
    file: File,
}

const MAXIMUM_PENDING_REPORTS: usize = 128;

impl HidrawTransport {
    pub fn open(path: &Path) -> io::Result<Self> {
        Ok(Self {
            file: OpenOptions::new().read(true).write(true).open(path)?,
        })
    }

    #[cfg(test)]
    pub(crate) fn from_file(file: File) -> Self {
        Self { file }
    }

    pub(crate) fn discard_pending(&mut self) -> io::Result<()> {
        let no_wait = Timespec::try_from(Duration::ZERO).map_err(io::Error::other)?;
        for _ in 0..MAXIMUM_PENDING_REPORTS {
            let mut descriptors = [PollFd::new(&self.file, PollFlags::IN)];
            match poll(&mut descriptors, Some(&no_wait)) {
                Ok(0) => return Ok(()),
                Ok(_) => {}
                Err(rustix::io::Errno::INTR) => continue,
                Err(error) => return Err(error.into()),
            }
            if descriptors[0]
                .revents()
                .intersects(PollFlags::HUP | PollFlags::ERR)
            {
                return Err(io::Error::from(io::ErrorKind::BrokenPipe));
            }
            let mut packet = [0; PACKET_SIZE];
            if self.file.read(&mut packet)? == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
        }
        Err(io::Error::other(
            "the security key sends reports without a request",
        ))
    }
}

impl Transport for HidrawTransport {
    fn send(&mut self, packet: &Packet) -> io::Result<()> {
        let mut report = [0; PACKET_SIZE + 1];
        report[0] = REPORT_ID;
        report[1..].copy_from_slice(packet);
        self.file.write_all(&report)
    }

    fn receive(&mut self, deadline: Instant) -> io::Result<Option<Packet>> {
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(None);
            }
            let timeout = Timespec::try_from(remaining).map_err(io::Error::other)?;
            let mut descriptors = [PollFd::new(&self.file, PollFlags::IN)];
            match poll(&mut descriptors, Some(&timeout)) {
                Ok(0) | Err(rustix::io::Errno::INTR) => continue,
                Ok(_) => {}
                Err(error) => return Err(error.into()),
            }
            let mut packet = [0; PACKET_SIZE];
            let length = self.file.read(&mut packet)?;
            if length == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            if length == PACKET_SIZE {
                return Ok(Some(packet));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const YUBIKEY_DESCRIPTOR: &[u8] = &[
        0x06, 0xd0, 0xf1, 0x09, 0x01, 0xa1, 0x01, 0x09, 0x20, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75,
        0x08, 0x95, 0x40, 0x81, 0x02, 0x09, 0x21, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08, 0x95,
        0x40, 0x91, 0x02, 0xc0,
    ];
    const KEYBOARD_DESCRIPTOR: &[u8] = &[
        0x05, 0x01, 0x09, 0x06, 0xa1, 0x01, 0x05, 0x07, 0x19, 0xe0, 0x29, 0xe7, 0xc0,
    ];

    fn socket_transport() -> (HidrawTransport, std::os::unix::net::UnixStream) {
        let (ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        let file = File::from(std::os::fd::OwnedFd::from(ours));
        (HidrawTransport { file }, theirs)
    }

    #[test]
    fn queued_reports_are_discarded() {
        let (mut transport, mut peer) = socket_transport();
        peer.write_all(&[1; PACKET_SIZE * 3]).unwrap();
        transport.discard_pending().unwrap();
        peer.write_all(&[2; PACKET_SIZE]).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        assert_eq!(transport.receive(deadline).unwrap(), Some([2; PACKET_SIZE]));
    }

    #[test]
    fn a_closed_security_key_is_not_used_again() {
        let (mut transport, peer) = socket_transport();
        drop(peer);
        assert!(transport.discard_pending().is_err());
    }

    #[test]
    fn a_security_key_that_does_not_stop_sending_is_not_used_again() {
        let (mut transport, mut peer) = socket_transport();
        let flood = vec![3; PACKET_SIZE * (MAXIMUM_PENDING_REPORTS + 1)];
        peer.write_all(&flood).unwrap();
        assert!(transport.discard_pending().is_err());
    }

    #[test]
    fn fido_descriptors_are_recognised() {
        assert!(is_fido_descriptor(YUBIKEY_DESCRIPTOR));
        assert!(!is_fido_descriptor(KEYBOARD_DESCRIPTOR));
        assert!(is_fido_descriptor(&[0x0b, 0x01, 0x00, 0xd0, 0xf1]));
        assert!(!is_fido_descriptor(&[0x06, 0xd0]));
        assert!(!is_fido_descriptor(&[0xfe, 0x10]));
        for length in 0..YUBIKEY_DESCRIPTOR.len() {
            let _ = is_fido_descriptor(&YUBIKEY_DESCRIPTOR[..length]);
        }
    }

    #[test]
    fn uevent_fields_are_read() {
        let (name, vendor, product) = parse_uevent(
            "DRIVER=hid-generic\nHID_ID=0003:00001050:00000407\nHID_NAME=Yubico YubiKey OTP+FIDO+CCID\n",
        );
        assert_eq!(name, "Yubico YubiKey OTP+FIDO+CCID");
        assert_eq!((vendor, product), (0x1050, 0x0407));
        assert_eq!(parse_uevent("HID_NAME=a\x1bb\n").0, "ab");
        assert_eq!(parse_uevent("HID_ID=bad\n"), (String::new(), 0, 0));
    }

    #[test]
    fn enumeration_reads_a_sysfs_tree() {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "agent-crabs-hidraw-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        for (name, descriptor) in [
            ("hidraw0", KEYBOARD_DESCRIPTOR),
            ("hidraw3", YUBIKEY_DESCRIPTOR),
        ] {
            let device = root.join("sys").join(name).join("device");
            fs::create_dir_all(&device).unwrap();
            fs::write(device.join("report_descriptor"), descriptor).unwrap();
            fs::write(
                device.join("uevent"),
                "HID_NAME=Key\nHID_ID=0003:00001050:00000407\n",
            )
            .unwrap();
        }
        let entries = enumerate_in(&root.join("sys"), Path::new("/dev")).unwrap();
        assert_eq!(
            entries,
            [DeviceEntry {
                path: PathBuf::from("/dev/hidraw3"),
                name: "Key".to_owned(),
                vendor: 0x1050,
                product: 0x0407,
            }]
        );
        assert_eq!(
            enumerate_in(&root.join("missing"), Path::new("/dev")).unwrap(),
            Vec::new()
        );
        fs::remove_dir_all(&root).unwrap();
    }
}
