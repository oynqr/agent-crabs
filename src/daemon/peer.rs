use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::net::{UnixListener, UnixStream};

use nix::sys::socket::getsockopt;
use nix::sys::socket::sockopt::PeerCredentials;

pub(crate) const ROOT_UID: u32 = 0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Peer {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
}

impl Peer {
    pub fn of(stream: &UnixStream) -> io::Result<Self> {
        let credentials = getsockopt(stream, PeerCredentials).map_err(io::Error::from)?;
        Ok(Self {
            pid: u32::try_from(credentials.pid()).unwrap_or_default(),
            uid: credentials.uid(),
            gid: credentials.gid(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SocketKind {
    Agent,
    Prompt,
}

pub(crate) const fn is_permitted(kind: SocketKind, owner: u32, uid: u32) -> bool {
    match kind {
        SocketKind::Agent => uid == owner || uid == ROOT_UID,
        SocketKind::Prompt => uid == owner,
    }
}

pub(crate) fn socket_owner(listener: &UnixListener) -> io::Result<u32> {
    let address = listener.local_addr()?;
    let path = address.as_pathname().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "the socket doesn't have a path in the file system",
        )
    })?;
    Ok(fs::metadata(path)?.uid())
}
