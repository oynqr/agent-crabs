use std::fmt;

pub(crate) const PACKET_SIZE: usize = 64;
pub(crate) const BROADCAST_CHANNEL: u32 = 0xffff_ffff;
const INITIALIZATION_HEADER: usize = 7;
const CONTINUATION_HEADER: usize = 5;
const INITIALIZATION_DATA: usize = PACKET_SIZE - INITIALIZATION_HEADER;
const CONTINUATION_DATA: usize = PACKET_SIZE - CONTINUATION_HEADER;
const MAXIMUM_SEQUENCE: usize = 0x80;
pub(crate) const MAXIMUM_PAYLOAD: usize =
    INITIALIZATION_DATA + MAXIMUM_SEQUENCE * CONTINUATION_DATA;
const COMMAND_FLAG: u8 = 0x80;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Command {
    Ping = 0x01,
    Message = 0x03,
    Lock = 0x04,
    Init = 0x06,
    Wink = 0x08,
    Cbor = 0x10,
    Cancel = 0x11,
    Keepalive = 0x3b,
    Error = 0x3f,
}

impl Command {
    pub(crate) const fn from_byte(byte: u8) -> Option<Self> {
        Some(match byte {
            0x01 => Self::Ping,
            0x03 => Self::Message,
            0x04 => Self::Lock,
            0x06 => Self::Init,
            0x08 => Self::Wink,
            0x10 => Self::Cbor,
            0x11 => Self::Cancel,
            0x3b => Self::Keepalive,
            0x3f => Self::Error,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FramingError {
    PayloadTooLarge,
    UnexpectedContinuation,
    WrongSequence,
    UnknownCommand(u8),
    LengthTooLarge,
}

impl fmt::Display for FramingError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PayloadTooLarge => formatter.write_str("the message is too large for CTAPHID"),
            Self::UnexpectedContinuation => {
                formatter.write_str("the security key sent a continuation packet without a start")
            }
            Self::WrongSequence => {
                formatter.write_str("the security key sent packets in the wrong sequence")
            }
            Self::UnknownCommand(command) => {
                write!(
                    formatter,
                    "the security key sent the unknown command {command:#04x}"
                )
            }
            Self::LengthTooLarge => {
                formatter.write_str("the security key sent a message length that is too large")
            }
        }
    }
}

impl std::error::Error for FramingError {}

pub(crate) type Packet = [u8; PACKET_SIZE];

pub fn fragment(
    channel: u32,
    command: Command,
    payload: &[u8],
) -> Result<Vec<Packet>, FramingError> {
    let length = u16::try_from(payload.len()).map_err(|_| FramingError::PayloadTooLarge)?;
    if payload.len() > MAXIMUM_PAYLOAD {
        return Err(FramingError::PayloadTooLarge);
    }
    let (first, rest) = payload.split_at(payload.len().min(INITIALIZATION_DATA));
    let mut packets = Vec::with_capacity(1 + rest.len().div_ceil(CONTINUATION_DATA));
    let mut packet = [0; PACKET_SIZE];
    packet[..4].copy_from_slice(&channel.to_be_bytes());
    packet[4] = command as u8 | COMMAND_FLAG;
    packet[5..7].copy_from_slice(&length.to_be_bytes());
    packet[INITIALIZATION_HEADER..INITIALIZATION_HEADER + first.len()].copy_from_slice(first);
    packets.push(packet);
    for (sequence, chunk) in rest.chunks(CONTINUATION_DATA).enumerate() {
        let mut packet = [0; PACKET_SIZE];
        packet[..4].copy_from_slice(&channel.to_be_bytes());
        packet[4] = u8::try_from(sequence).expect("the payload length limits the sequence");
        packet[CONTINUATION_HEADER..CONTINUATION_HEADER + chunk.len()].copy_from_slice(chunk);
        packets.push(packet);
    }
    Ok(packets)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub command: Command,
    pub payload: Vec<u8>,
}

#[derive(Debug, Default)]
pub struct Reassembler {
    pending: Option<Pending>,
}

#[derive(Debug)]
struct Pending {
    command: Command,
    length: usize,
    payload: Vec<u8>,
    sequence: u8,
}

impl Reassembler {
    pub fn push(&mut self, channel: u32, packet: &Packet) -> Result<Option<Message>, FramingError> {
        let packet_channel = u32::from_be_bytes(packet[..4].try_into().expect("four bytes"));
        if packet_channel != channel {
            return Ok(None);
        }
        let marker = packet[4];
        if marker & COMMAND_FLAG != 0 {
            let command_byte = marker & !COMMAND_FLAG;
            let command = Command::from_byte(command_byte)
                .ok_or(FramingError::UnknownCommand(command_byte))?;
            let length = usize::from(u16::from_be_bytes([packet[5], packet[6]]));
            if length > MAXIMUM_PAYLOAD {
                return Err(FramingError::LengthTooLarge);
            }
            let first = length.min(INITIALIZATION_DATA);
            let mut payload = Vec::with_capacity(length);
            payload
                .extend_from_slice(&packet[INITIALIZATION_HEADER..INITIALIZATION_HEADER + first]);
            self.pending = Some(Pending {
                command,
                length,
                payload,
                sequence: 0,
            });
        } else {
            let pending = self
                .pending
                .as_mut()
                .ok_or(FramingError::UnexpectedContinuation)?;
            if marker != pending.sequence {
                self.pending = None;
                return Err(FramingError::WrongSequence);
            }
            pending.sequence += 1;
            let wanted = (pending.length - pending.payload.len()).min(CONTINUATION_DATA);
            pending
                .payload
                .extend_from_slice(&packet[CONTINUATION_HEADER..CONTINUATION_HEADER + wanted]);
        }
        let complete = self
            .pending
            .as_ref()
            .is_some_and(|pending| pending.payload.len() == pending.length);
        if !complete {
            return Ok(None);
        }
        let pending = self.pending.take().expect("a complete message is pending");
        Ok(Some(Message {
            command: pending.command,
            payload: pending.payload,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHANNEL: u32 = 0x0102_0304;

    fn reassemble(packets: &[Packet]) -> Message {
        let mut reassembler = Reassembler::default();
        let mut result = None;
        for (index, packet) in packets.iter().enumerate() {
            let message = reassembler.push(CHANNEL, packet).unwrap();
            assert_eq!(message.is_some(), index + 1 == packets.len());
            result = message;
        }
        result.unwrap()
    }

    #[test]
    fn messages_of_all_sizes_round_trip() {
        for length in [0, 1, 56, 57, 58, 116, 117, 1000, MAXIMUM_PAYLOAD] {
            let payload: Vec<u8> = (0..length)
                .map(|index| u8::try_from(index % 251).unwrap())
                .collect();
            let packets = fragment(CHANNEL, Command::Cbor, &payload).unwrap();
            let expected_packets = if length <= INITIALIZATION_DATA {
                1
            } else {
                1 + (length - INITIALIZATION_DATA).div_ceil(CONTINUATION_DATA)
            };
            assert_eq!(packets.len(), expected_packets, "{length}");
            let message = reassemble(&packets);
            assert_eq!(message.command, Command::Cbor);
            assert_eq!(message.payload, payload);
        }
    }

    #[test]
    fn packet_layout_matches_the_specification() {
        let packets = fragment(CHANNEL, Command::Init, &[0xaa; 8]).unwrap();
        assert_eq!(&packets[0][..7], &[1, 2, 3, 4, 0x86, 0, 8]);
        assert_eq!(&packets[0][7..15], &[0xaa; 8]);
        assert!(packets[0][15..].iter().all(|byte| *byte == 0));
        let packets = fragment(CHANNEL, Command::Message, &[0x55; 60]).unwrap();
        assert_eq!(&packets[1][..5], &[1, 2, 3, 4, 0]);
        assert_eq!(&packets[1][5..8], &[0x55; 3]);
    }

    #[test]
    fn too_large_payloads_are_rejected() {
        assert_eq!(
            fragment(CHANNEL, Command::Cbor, &vec![0; MAXIMUM_PAYLOAD + 1]).unwrap_err(),
            FramingError::PayloadTooLarge
        );
        let mut packet = [0; PACKET_SIZE];
        packet[..4].copy_from_slice(&CHANNEL.to_be_bytes());
        packet[4] = 0x90;
        packet[5..7].copy_from_slice(&u16::try_from(MAXIMUM_PAYLOAD + 1).unwrap().to_be_bytes());
        assert_eq!(
            Reassembler::default().push(CHANNEL, &packet).unwrap_err(),
            FramingError::LengthTooLarge
        );
    }

    #[test]
    fn other_channels_are_ignored() {
        let packets = fragment(0x0909_0909, Command::Cbor, &[1, 2, 3]).unwrap();
        assert_eq!(
            Reassembler::default().push(CHANNEL, &packets[0]).unwrap(),
            None
        );
    }

    #[test]
    fn sequence_errors_are_detected() {
        let packets = fragment(CHANNEL, Command::Cbor, &[7; 200]).unwrap();
        let mut reassembler = Reassembler::default();
        assert_eq!(
            reassembler.push(CHANNEL, &packets[1]).unwrap_err(),
            FramingError::UnexpectedContinuation
        );
        reassembler.push(CHANNEL, &packets[0]).unwrap();
        assert_eq!(
            reassembler.push(CHANNEL, &packets[2]).unwrap_err(),
            FramingError::WrongSequence
        );
        assert_eq!(
            reassembler.push(CHANNEL, &packets[1]).unwrap_err(),
            FramingError::UnexpectedContinuation
        );
    }

    #[test]
    fn a_new_start_replaces_a_partial_message() {
        let long = fragment(CHANNEL, Command::Cbor, &[7; 200]).unwrap();
        let short = fragment(CHANNEL, Command::Keepalive, &[1]).unwrap();
        let mut reassembler = Reassembler::default();
        reassembler.push(CHANNEL, &long[0]).unwrap();
        let message = reassembler.push(CHANNEL, &short[0]).unwrap().unwrap();
        assert_eq!(message.command, Command::Keepalive);
    }

    #[test]
    fn unknown_commands_are_rejected() {
        let mut packet = [0; PACKET_SIZE];
        packet[..4].copy_from_slice(&CHANNEL.to_be_bytes());
        packet[4] = 0xc0;
        assert_eq!(
            Reassembler::default().push(CHANNEL, &packet).unwrap_err(),
            FramingError::UnknownCommand(0x40)
        );
    }
}
