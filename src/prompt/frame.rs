use std::io::{self, IoSlice, IoSliceMut, Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;

use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, recvmsg, sendmsg,
};
use zeroize::Zeroizing;

pub const MAXIMUM_FRAME_LENGTH: usize = 64 * 1024;
pub const MAXIMUM_FRAME_DESCRIPTORS: usize = 1;

const HEADER_LENGTH: usize = 4;

fn too_long() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "the prompt message is too long")
}

fn header(length: usize) -> io::Result<[u8; HEADER_LENGTH]> {
    if length > MAXIMUM_FRAME_LENGTH {
        return Err(too_long());
    }
    Ok(u32::try_from(length).map_err(|_| too_long())?.to_be_bytes())
}

fn body_length(header: [u8; HEADER_LENGTH]) -> io::Result<usize> {
    let length = usize::try_from(u32::from_be_bytes(header)).map_err(|_| too_long())?;
    if length > MAXIMUM_FRAME_LENGTH {
        return Err(too_long());
    }
    Ok(length)
}

pub fn write_frame(stream: &mut impl Write, payload: &[u8]) -> io::Result<()> {
    let mut frame = Zeroizing::new(Vec::with_capacity(HEADER_LENGTH + payload.len()));
    frame.extend_from_slice(&header(payload.len())?);
    frame.extend_from_slice(payload);
    stream.write_all(&frame)?;
    stream.flush()
}

pub fn send_frame_with_descriptor(
    stream: &mut UnixStream,
    payload: &[u8],
    descriptor: BorrowedFd<'_>,
) -> io::Result<()> {
    let mut frame = Vec::with_capacity(HEADER_LENGTH + payload.len());
    frame.extend_from_slice(&header(payload.len())?);
    frame.extend_from_slice(payload);
    let descriptors = [descriptor];
    let mut space = [MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if !control.push(SendAncillaryMessage::ScmRights(&descriptors)) {
        return Err(io::Error::other("the descriptor does not fit"));
    }
    let sent = loop {
        match sendmsg(
            &*stream,
            &[IoSlice::new(&frame)],
            &mut control,
            SendFlags::NOSIGNAL,
        ) {
            Err(rustix::io::Errno::INTR) => {}
            result => break result?,
        }
    };
    stream.write_all(frame.get(sent..).unwrap_or_default())?;
    stream.flush()
}

fn read_body(
    stream: &mut impl Read,
    header: [u8; HEADER_LENGTH],
) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut body = Zeroizing::new(vec![0; body_length(header)?]);
    stream.read_exact(&mut body)?;
    Ok(body)
}

pub fn read_frame(stream: &mut impl Read) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let mut header = [0; HEADER_LENGTH];
    let mut filled = 0;
    while filled < HEADER_LENGTH {
        match stream.read(&mut header[filled..]) {
            Ok(0) if filled == 0 => return Ok(None),
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(count) => filled += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    read_body(stream, header).map(Some)
}

pub struct ReceivedFrame {
    pub payload: Zeroizing<Vec<u8>>,
    pub descriptors: Vec<OwnedFd>,
}

pub fn receive_frame(stream: &mut UnixStream) -> io::Result<Option<ReceivedFrame>> {
    let mut header = [0; HEADER_LENGTH];
    let mut filled = 0;
    let mut descriptors = Vec::new();
    while filled < HEADER_LENGTH {
        let mut space = [MaybeUninit::<u8>::uninit();
            rustix::cmsg_space!(ScmRights(MAXIMUM_FRAME_DESCRIPTORS))];
        let mut control = RecvAncillaryBuffer::new(&mut space);
        let mut slices = [IoSliceMut::new(&mut header[filled..])];
        let received = match recvmsg(&*stream, &mut slices, &mut control, RecvFlags::CMSG_CLOEXEC) {
            Ok(received) => received,
            Err(rustix::io::Errno::INTR) => continue,
            Err(error) => return Err(error.into()),
        };
        for message in control.drain() {
            if let RecvAncillaryMessage::ScmRights(received) = message {
                descriptors.extend(received);
            }
        }
        if received.flags.contains(ReturnFlags::CTRUNC) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the prompt message has too many descriptors",
            ));
        }
        match received.bytes {
            0 if filled == 0 => return Ok(None),
            0 => return Err(io::ErrorKind::UnexpectedEof.into()),
            count => filled += count,
        }
    }
    let payload = read_body(stream, header)?;
    Ok(Some(ReceivedFrame {
        payload,
        descriptors,
    }))
}
