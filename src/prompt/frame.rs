use std::io::{self, IoSlice, IoSliceMut, Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, recvmsg, sendmsg,
};
use zeroize::Zeroizing;

pub(crate) const MAXIMUM_FRAME_LENGTH: usize = 64 * 1024;
pub(crate) const MAXIMUM_FRAME_DESCRIPTORS: usize = 1;
pub(crate) const WRITE_TIMEOUT: Duration = Duration::from_secs(2);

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

fn timed_out() -> io::Error {
    io::ErrorKind::TimedOut.into()
}

fn arm(stream: &UnixStream, deadline: Instant) -> io::Result<()> {
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .filter(|duration| !duration.is_zero())
        .ok_or_else(timed_out)?;
    stream.set_write_timeout(Some(remaining))
}

fn write_all_before(
    stream: &mut UnixStream,
    mut bytes: &[u8],
    deadline: Instant,
) -> io::Result<()> {
    while !bytes.is_empty() {
        arm(stream, deadline)?;
        match stream.write(bytes) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(count) => bytes = &bytes[count..],
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                ) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

pub(crate) fn send_frame_before(
    stream: &mut UnixStream,
    payload: &[u8],
    descriptor: Option<BorrowedFd<'_>>,
    deadline: Instant,
) -> io::Result<()> {
    let mut frame = Zeroizing::new(Vec::with_capacity(HEADER_LENGTH + payload.len()));
    frame.extend_from_slice(&header(payload.len())?);
    frame.extend_from_slice(payload);
    let Some(descriptor) = descriptor else {
        return write_all_before(stream, &frame, deadline);
    };
    let descriptors = [descriptor];
    let mut space = [MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if !control.push(SendAncillaryMessage::ScmRights(&descriptors)) {
        return Err(io::Error::other("the descriptor doesn't fit"));
    }
    let sent = loop {
        arm(stream, deadline)?;
        match sendmsg(
            &*stream,
            &[IoSlice::new(&frame)],
            &mut control,
            SendFlags::NOSIGNAL,
        ) {
            Err(rustix::io::Errno::INTR | rustix::io::Errno::AGAIN) => {}
            result => break result?,
        }
    };
    write_all_before(stream, frame.get(sent..).unwrap_or_default(), deadline)
}

#[cfg(test)]
pub(crate) fn send_frame_with_descriptor(
    stream: &mut UnixStream,
    payload: &[u8],
    descriptor: BorrowedFd<'_>,
) -> io::Result<()> {
    send_frame_before(
        stream,
        payload,
        Some(descriptor),
        Instant::now() + WRITE_TIMEOUT,
    )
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

pub(crate) struct ReceivedFrame {
    pub payload: Zeroizing<Vec<u8>>,
    pub(crate) descriptors: Vec<OwnedFd>,
}

pub(crate) fn receive_frame(stream: &mut UnixStream) -> io::Result<Option<ReceivedFrame>> {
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
