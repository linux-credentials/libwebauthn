use std::convert::TryInto;
use std::io::{Cursor as IOCursor, Error as IOError, ErrorKind as IOErrorKind};

use byteorder::{BigEndian, ReadBytesExt, WriteBytesExt};
use num_enum::{IntoPrimitive, TryFromPrimitive};
use tracing::warn;

const BROADCAST_CID: u32 = 0xFFFFFFFF;
const PACKET_INITIAL_HEADER_SIZE: usize = 7;
const PACKET_INITIAL_CMD_MASK: u8 = 0x80;
const PACKET_CONT_HEADER_SIZE: usize = 5;
const PACKET_CONT_SEQ_MAX: u8 = 0x7F;

#[derive(Debug, IntoPrimitive, TryFromPrimitive, Copy, Clone, PartialEq)]
#[repr(u8)]
pub enum HidCommand {
    Ping = 0x01,
    Msg = 0x03,
    Lock = 0x04,
    Init = 0x06,
    Wink = 0x08,
    Cbor = 0x10,
    Cancel = 0x11,
    Sync = 0x3C,
    KeepAlive = 0x3B,
    Error = 0x3F,
}

#[derive(Debug, Clone)]
pub struct HidMessage {
    pub cid: u32,
    pub cmd: HidCommand,
    pub payload: Vec<u8>,
}

impl HidMessage {
    pub fn new(cid: u32, cmd: HidCommand, payload: &[u8]) -> Self {
        Self {
            cid,
            cmd,
            payload: Vec::from(payload),
        }
    }

    pub fn broadcast(cmd: HidCommand, payload: &[u8]) -> Self {
        Self::new(BROADCAST_CID, cmd, payload)
    }

    pub fn packets(&self, packet_size: usize) -> Result<Vec<Vec<u8>>, IOError> {
        if packet_size < PACKET_INITIAL_HEADER_SIZE + 1 {
            return Err(IOError::new(
                IOErrorKind::InvalidData,
                format!("Desired packet size is unsupported: {}", packet_size),
            ));
        }

        let mut payload = self.payload.as_slice().iter().cloned().peekable();
        let mut packets = vec![];

        // Initial fragment
        let mut packet = vec![];
        packet.write_u32::<BigEndian>(self.cid)?;
        packet.write_u8(self.cmd as u8 | PACKET_INITIAL_CMD_MASK)?;
        packet.write_u16::<BigEndian>(payload.len() as u16)?;
        let mut chunk: Vec<u8> = payload
            .by_ref()
            .take(packet_size - PACKET_INITIAL_HEADER_SIZE)
            .collect();
        packet.append(&mut chunk);
        packets.push(packet);

        // Sequence fragments
        let mut seq: u8 = 0;
        while payload.peek().is_some() {
            if seq > PACKET_CONT_SEQ_MAX {
                return Err(IOError::new(
                    IOErrorKind::InvalidData,
                    format!("Payload is too large for packet size ({}), and would exceed maximum number of packets.", packet_size),
                ));
            }

            let mut packet = vec![];
            packet.write_u32::<BigEndian>(self.cid)?;
            packet.write_u8(seq)?;

            let mut chunk: Vec<u8> = payload
                .by_ref()
                .take(packet_size - PACKET_CONT_HEADER_SIZE)
                .collect();
            packet.append(&mut chunk);
            packets.push(packet);
            seq += 1;
        }

        Ok(packets)
    }
}

#[derive(Debug, PartialEq)]
pub enum HidMessageParserState {
    MorePacketsExpected,
    Done,
}

#[derive(Debug)]
pub struct HidMessageParser {
    packets: Vec<Vec<u8>>,
}

impl Default for HidMessageParser {
    fn default() -> Self {
        Self::new()
    }
}

impl HidMessageParser {
    pub fn new() -> Self {
        Self { packets: vec![] }
    }

    pub fn update(&mut self, packet: &[u8]) -> Result<HidMessageParserState, IOError> {
        if (self.packets.is_empty() && packet.len() < PACKET_INITIAL_HEADER_SIZE)
            || packet.len() < PACKET_CONT_HEADER_SIZE + 1
        {
            warn!("Packet length is invalid");
            return Err(IOError::new(
                IOErrorKind::InvalidInput,
                "Packet length is invalid",
            ));
        }

        // CID 0x00000000 is reserved (CTAP 2.2 §11.2.4); reject all-zero frames.
        if packet.iter().all(|&b| b == 0) {
            warn!("Received all-zero packet, rejecting");
            return Err(IOError::new(
                IOErrorKind::InvalidData,
                "All-zero packet is not a valid CTAPHID frame",
            ));
        }

        if self.packets.is_empty() {
            // First packet must be an initialization packet: high bit of
            // byte 4 set (CTAP 2.2 §11.2.4).
            let is_initialization = packet
                .get(4)
                .is_some_and(|&byte| byte & PACKET_INITIAL_CMD_MASK != 0);
            if !is_initialization {
                warn!("First packet is not an initialization packet");
                return Err(IOError::new(
                    IOErrorKind::InvalidData,
                    "First packet must be an initialization packet",
                ));
            }
        } else {
            // Continuation packets: same CID as the initial packet, SEQ has
            // high bit cleared, SEQ starts at 0 and increments monotonically.
            let initial_cid = self.packets.first().and_then(|initial| initial.get(..4));
            if packet.get(..4) != initial_cid {
                warn!("Continuation packet CID does not match initial packet");
                return Err(IOError::new(
                    IOErrorKind::InvalidData,
                    "Continuation packet CID mismatch",
                ));
            }
            let Some(&seq) = packet.get(4) else {
                return Err(IOError::new(
                    IOErrorKind::InvalidData,
                    "Packet length is invalid",
                ));
            };
            if seq & PACKET_INITIAL_CMD_MASK != 0 {
                warn!(seq, "Unexpected init packet during continuation");
                return Err(IOError::new(
                    IOErrorKind::InvalidData,
                    "Unexpected initialization packet during continuation",
                ));
            }
            let expected_seq = (self.packets.len() - 1) as u8;
            if expected_seq > PACKET_CONT_SEQ_MAX {
                warn!(seq, "Continuation count exceeds maximum SEQ");
                return Err(IOError::new(
                    IOErrorKind::InvalidData,
                    "Too many continuation packets",
                ));
            }
            if seq != expected_seq {
                warn!({ seq, expected_seq }, "Out-of-order continuation SEQ");
                return Err(IOError::new(
                    IOErrorKind::InvalidData,
                    "Out-of-order continuation SEQ",
                ));
            }
        }

        self.packets.push(Vec::from(packet));
        if self.more_packets_needed() {
            Ok(HidMessageParserState::MorePacketsExpected)
        } else {
            Ok(HidMessageParserState::Done)
        }
    }

    fn more_packets_needed(&self) -> bool {
        match self.expected_bytes() {
            None => true,
            Some(expected) => expected > self.payload_len(),
        }
    }

    fn expected_bytes(&self) -> Option<usize> {
        let initial = self.packets.first()?;
        let b5 = *initial.get(5)?;
        let b6 = *initial.get(6)?;
        let mut cursor = IOCursor::new(vec![b5, b6]);
        Some(cursor.read_u16::<BigEndian>().ok()? as usize)
    }

    fn payload_len(&self) -> usize {
        let Some((initial, continuations)) = self.packets.split_first() else {
            return 0;
        };

        let mut payload_len = initial.len().saturating_sub(PACKET_INITIAL_HEADER_SIZE);
        for cont_packet in continuations {
            payload_len += cont_packet.len().saturating_sub(PACKET_CONT_HEADER_SIZE);
        }
        payload_len
    }

    pub fn message(&self) -> Result<HidMessage, IOError> {
        if self.more_packets_needed() {
            return Err(IOError::new(
                IOErrorKind::InvalidData,
                "Message is not yet complete, more packets need to be ingested.",
            ));
        }

        let (initial, continuations) = self
            .packets
            .split_first()
            .ok_or_else(|| IOError::new(IOErrorKind::InvalidData, "Message has no packets"))?;
        let mut cursor = IOCursor::new(initial);
        let cid = cursor.read_u32::<BigEndian>()?;
        let cmd = cursor.read_u8()? ^ PACKET_INITIAL_CMD_MASK;
        let Ok(cmd) = cmd.try_into() else {
            warn!(?cmd, "Invalid HID message command");
            return Err(IOError::new(
                IOErrorKind::InvalidData,
                format!("Invalid HID message command: {:?}", cmd),
            ));
        };
        let expected_size = cursor.read_u16::<BigEndian>()?;

        let mut payload = vec![];
        if let Some(initial_payload) = initial.get(PACKET_INITIAL_HEADER_SIZE..) {
            payload.extend(initial_payload);
        }
        for cont_packet in continuations {
            if let Some(cont_payload) = cont_packet.get(PACKET_CONT_HEADER_SIZE..) {
                payload.extend_from_slice(cont_payload);
            }
        }

        payload.truncate(expected_size as usize);
        Ok(HidMessage::new(cid, cmd, &payload))
    }
}

#[cfg(test)]
mod tests {
    use crate::transport::hid::framing::{
        HidCommand, HidMessage, HidMessageParser, HidMessageParserState,
    };
    use std::io::ErrorKind as IOErrorKind;

    const CHANNEL_ID: u32 = 0xC0_C1_C2_C3;

    #[test]
    fn encode_single_packet() {
        let msg = HidMessage::new(CHANNEL_ID, HidCommand::Msg, &[0x0A, 0x0B, 0x0C, 0x0D]);
        let expected: Vec<Vec<u8>> = vec![vec![
            0xC0, 0xC1, 0xC2, 0xC3, 0x83, 0x00, 0x04, 0x0A, 0x0B, 0x0C, 0x0D,
        ]];
        assert_eq!(msg.packets(11).unwrap(), expected)
    }

    #[test]
    fn encode_broadcast() {
        let msg = HidMessage::broadcast(HidCommand::Msg, &[0x0A, 0x0B, 0x0C, 0x0D]);
        let expected: Vec<Vec<u8>> = vec![vec![
            0xFF, 0xFF, 0xFF, 0xFF, 0x83, 0x00, 0x04, 0x0A, 0x0B, 0x0C, 0x0D,
        ]];
        assert_eq!(msg.packets(11).unwrap(), expected)
    }

    #[test]
    fn encode_multiple_packets() {
        let msg = HidMessage::new(
            CHANNEL_ID,
            HidCommand::Msg,
            &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08],
        );
        let expected: Vec<Vec<u8>> = vec![
            vec![0xC0, 0xC1, 0xC2, 0xC3, 0x83, 0x00, 0x08, 0x01],
            vec![0xC0, 0xC1, 0xC2, 0xC3, 0x00, 0x02, 0x03, 0x04],
            vec![0xC0, 0xC1, 0xC2, 0xC3, 0x01, 0x05, 0x06, 0x07],
            vec![0xC0, 0xC1, 0xC2, 0xC3, 0x02, 0x08],
        ];
        assert_eq!(msg.packets(8).unwrap(), expected)
    }

    #[test]
    fn encode_too_large() {
        let msg = HidMessage::new(CHANNEL_ID, HidCommand::Msg, &[0x00; 0xFFFF]);
        assert_eq!(
            msg.packets(8).map_err(|err| err.kind()).unwrap_err(),
            IOErrorKind::InvalidData
        );
    }

    // CTAP 2.2 §11.2.4: with 64-byte packets the maximum payload is
    // 64 - 7 + 128 * (64 - 5) = 7609 bytes.
    #[test]
    fn encode_maximum_payload() {
        let msg = HidMessage::new(CHANNEL_ID, HidCommand::Cbor, &[0xAB; 7609]);
        let packets = msg.packets(64).unwrap();
        assert_eq!(packets.len(), 129);
        assert_eq!(packets[128][4], 0x7F);

        let mut parser = HidMessageParser::new();
        for packet in &packets {
            parser.update(packet).unwrap();
        }
        assert_eq!(parser.message().unwrap().payload, msg.payload);

        let msg = HidMessage::new(CHANNEL_ID, HidCommand::Cbor, &[0xAB; 7610]);
        assert_eq!(
            msg.packets(64).map_err(|err| err.kind()).unwrap_err(),
            IOErrorKind::InvalidData
        );
    }

    #[test]
    fn parse_single_packet() {
        let mut parser = HidMessageParser::new();
        assert_eq!(
            parser
                .update(&[0xC0, 0xC1, 0xC2, 0xC3, 0x83, 0x00, 0x04, 0x0A, 0x0B, 0x0C, 0x0D,])
                .unwrap(),
            HidMessageParserState::Done
        );
        let msg = parser.message().unwrap();
        assert_eq!(msg.cid, CHANNEL_ID);
        assert_eq!(msg.cmd, HidCommand::Msg);
        assert_eq!(msg.payload, vec![0x0A, 0x0B, 0x0C, 0x0D]);
    }

    #[test]
    fn parse_multiple_packets() {
        let mut parser = HidMessageParser::new();
        assert_eq!(
            parser
                .update(&[0xC0, 0xC1, 0xC2, 0xC3, 0x83, 0x00, 0x05, 0x0A])
                .unwrap(),
            HidMessageParserState::MorePacketsExpected
        );
        assert_eq!(
            parser
                .update(&[0xC0, 0xC1, 0xC2, 0xC3, 0x00, 0x0B, 0x0C])
                .unwrap(),
            HidMessageParserState::MorePacketsExpected
        );
        assert_eq!(
            parser
                .update(&[0xC0, 0xC1, 0xC2, 0xC3, 0x01, 0x0D, 0x0E, 0xFF]) // excess byte
                .unwrap(),
            HidMessageParserState::Done
        );

        let msg = parser.message().unwrap();
        assert_eq!(msg.cid, CHANNEL_ID);
        assert_eq!(msg.cmd, HidCommand::Msg);
        assert_eq!(msg.payload, vec![0x0A, 0x0B, 0x0C, 0x0D, 0x0E]);
    }

    #[test]
    fn parse_continuation_with_wrong_cid_is_rejected() {
        let mut parser = HidMessageParser::new();
        assert_eq!(
            parser
                .update(&[0xC0, 0xC1, 0xC2, 0xC3, 0x83, 0x00, 0x05, 0x0A])
                .unwrap(),
            HidMessageParserState::MorePacketsExpected
        );
        // Continuation from a different channel.
        let err = parser
            .update(&[0xD0, 0xD1, 0xD2, 0xD3, 0x00, 0x0B, 0x0C])
            .unwrap_err();
        assert_eq!(err.kind(), IOErrorKind::InvalidData);
    }

    #[test]
    fn parse_continuation_with_non_zero_first_seq_is_rejected() {
        let mut parser = HidMessageParser::new();
        assert_eq!(
            parser
                .update(&[0xC0, 0xC1, 0xC2, 0xC3, 0x83, 0x00, 0x05, 0x0A])
                .unwrap(),
            HidMessageParserState::MorePacketsExpected
        );
        // First continuation must have SEQ=0.
        let err = parser
            .update(&[0xC0, 0xC1, 0xC2, 0xC3, 0x01, 0x0B, 0x0C])
            .unwrap_err();
        assert_eq!(err.kind(), IOErrorKind::InvalidData);
    }

    #[test]
    fn parse_continuation_with_non_monotonic_seq_is_rejected() {
        let mut parser = HidMessageParser::new();
        assert_eq!(
            parser
                .update(&[0xC0, 0xC1, 0xC2, 0xC3, 0x83, 0x00, 0x07, 0x0A])
                .unwrap(),
            HidMessageParserState::MorePacketsExpected
        );
        assert_eq!(
            parser
                .update(&[0xC0, 0xC1, 0xC2, 0xC3, 0x00, 0x0B, 0x0C])
                .unwrap(),
            HidMessageParserState::MorePacketsExpected
        );
        // Skipping SEQ=1 and jumping to SEQ=2 is not allowed.
        let err = parser
            .update(&[0xC0, 0xC1, 0xC2, 0xC3, 0x02, 0x0D, 0x0E])
            .unwrap_err();
        assert_eq!(err.kind(), IOErrorKind::InvalidData);
    }

    #[test]
    fn parse_init_packet_after_init_is_rejected() {
        let mut parser = HidMessageParser::new();
        assert_eq!(
            parser
                .update(&[0xC0, 0xC1, 0xC2, 0xC3, 0x83, 0x00, 0x05, 0x0A])
                .unwrap(),
            HidMessageParserState::MorePacketsExpected
        );
        // Another init packet (high bit set on byte 4) for a new transaction.
        let err = parser
            .update(&[0xC0, 0xC1, 0xC2, 0xC3, 0x83, 0x00, 0x05, 0x0B])
            .unwrap_err();
        assert_eq!(err.kind(), IOErrorKind::InvalidData);
    }

    #[test]
    fn parse_all_zero_packet_is_rejected() {
        let mut parser = HidMessageParser::new();
        let err = parser.update(&[0u8; 64]).unwrap_err();
        assert_eq!(err.kind(), IOErrorKind::InvalidData);
    }

    #[test]
    fn parse_first_packet_must_be_init_packet() {
        // High bit of byte 4 cleared means continuation; not allowed first.
        let mut parser = HidMessageParser::new();
        let err = parser
            .update(&[0xC0, 0xC1, 0xC2, 0xC3, 0x00, 0x00, 0x05, 0x0A])
            .unwrap_err();
        assert_eq!(err.kind(), IOErrorKind::InvalidData);
    }
}
