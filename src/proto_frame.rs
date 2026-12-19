//! Wire framing.
//!
//! ```text
//! +--------+------------------+---------------------+
//! | tag(1) | body length(4)   | body (<= 4 MiB)     |
//! +--------+------------------+---------------------+
//! ```
//!
//! `tag` is one of the `TYPE_*` constants. Bit 7 is set when the body is the
//! `rustbinary` profile instead of JSON, so a peer can switch codecs per
//! message and an older peer that only speaks JSON keeps working unchanged.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::proto::msg::Message;

/// Maximum encoded payload size, excluding the five-byte frame header.
pub const MAX_FRAME_BODY: u32 = 4 * 1024 * 1024;

/// Marks a `rustbinary` body.
pub const BINARY_FLAG: u8 = 0x80;

/// Type tag plus `u32` little-endian length.
pub const HEADER_LEN: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Codec {
    Json,
    Binary,
}

impl Codec {
    pub const fn is_binary(self) -> bool {
        matches!(self, Self::Binary)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Binary => "binary",
        }
    }
}

#[derive(Debug)]
pub enum FrameError {
    UnknownType(u8),
    TooLarge(u32),
    Json(nextjson::Error),
    Binary(String),
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownType(byte) => write!(f, "unknown message type: 0x{byte:02x}"),
            Self::TooLarge(len) => write!(f, "message body too large: {len} bytes"),
            Self::Json(err) => write!(f, "json: {err}"),
            Self::Binary(err) => write!(f, "binary: {err}"),
        }
    }
}

impl core::error::Error for FrameError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub type_byte: u8,
    pub codec: Codec,
    pub len: u32,
}

impl FrameHeader {
    pub fn new(type_byte: u8, codec: Codec, len: u32) -> Result<Self, FrameError> {
        if !Message::supports(type_byte) {
            return Err(FrameError::UnknownType(type_byte));
        }
        if len > MAX_FRAME_BODY {
            return Err(FrameError::TooLarge(len));
        }
        Ok(Self {
            type_byte,
            codec,
            len,
        })
    }

    pub fn encode(self, out: &mut [u8; HEADER_LEN]) {
        let tag = if self.codec.is_binary() {
            self.type_byte | BINARY_FLAG
        } else {
            self.type_byte
        };
        out[0] = tag;
        out[1..].copy_from_slice(&self.len.to_le_bytes());
    }

    pub fn decode(raw: [u8; HEADER_LEN]) -> Result<Self, FrameError> {
        let tag = raw[0];
        let codec = if tag & BINARY_FLAG != 0 {
            Codec::Binary
        } else {
            Codec::Json
        };
        let type_byte = tag & !BINARY_FLAG;
        let len = u32::from_le_bytes([raw[1], raw[2], raw[3], raw[4]]);
        Self::new(type_byte, codec, len)
    }
}

impl Message {
    /// Decodes the first complete frame and advances `input` past it.
    ///
    /// Returns `Ok(None)` if the header or payload is incomplete. Incomplete
    /// frames and errors leave `input` untouched. At EOF, a nonempty remainder
    /// after `Ok(None)` indicates a truncated frame.
    ///
    /// # Errors
    ///
    /// Returns [`FrameError`] immediately for an invalid header, including a
    /// length above [`MAX_FRAME_BODY`], or if the complete payload is invalid.
    pub fn decode_frame(input: &mut &[u8]) -> Result<Option<(Self, Codec)>, FrameError> {
        let Some((raw, rest)) = input.split_first_chunk::<HEADER_LEN>() else {
            return Ok(None);
        };
        let header = FrameHeader::decode(*raw)?;
        let Some((body, remainder)) = rest.split_at_checked(header.len as usize) else {
            return Ok(None);
        };
        let message = Self::decode_body(header.type_byte, body, header.codec)?;
        *input = remainder;
        Ok(Some((message, header.codec)))
    }

    /// Encodes the message and returns a complete frame.
    pub fn encode_frame(&self, codec: Codec) -> Result<Vec<u8>, FrameError> {
        let mut frame = Vec::with_capacity(HEADER_LEN + 64);
        self.encode_frame_into(codec, &mut frame)?;
        Ok(frame)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::msg::{Ping, UdpPacket};
    use alloc::format;

    fn roundtrip(msg: Message, codec: Codec) {
        let frame = msg.encode_frame(codec).unwrap();
        let header = FrameHeader::decode(frame[..HEADER_LEN].try_into().unwrap()).unwrap();
        assert_eq!(header.codec, codec);
        assert_eq!(header.len as usize, frame.len() - HEADER_LEN);
        let decoded =
            Message::decode_body(header.type_byte, &frame[HEADER_LEN..], header.codec).unwrap();
        assert_eq!(format!("{decoded:?}"), format!("{msg:?}"));
    }

    #[test]
    fn both_codecs_roundtrip() {
        let ping = Message::Ping(Ping {
            auth_digest: "deadbeef".into(),
            timestamp: 1_700_000_000,
        });
        roundtrip(ping.clone(), Codec::Json);
        roundtrip(ping, Codec::Binary);

        let udp = Message::UdpPacket(UdpPacket {
            content: alloc::vec![0, 1, 2, 250, 255],
            local_addr: None,
            remote_addr: None,
        });
        roundtrip(udp.clone(), Codec::Json);
        roundtrip(udp, Codec::Binary);
    }

    #[test]
    fn binary_flag_is_not_a_type_byte() {
        assert!(FrameHeader::decode([b'Z', 0, 0, 0, 0]).is_err());
        assert!(FrameHeader::new(BINARY_FLAG | b'A', Codec::Json, 0).is_err());
        let raw = [BINARY_FLAG | b'A', 0, 0, 0, 0];
        assert_eq!(FrameHeader::decode(raw).unwrap().type_byte, b'A');
    }

    #[test]
    fn binary_is_smaller_than_json() {
        let msg = Message::NewTunnel(crate::proto::msg::NewTunnel {
            tunnel_name: "ssh".into(),
            protocol: "tcp".into(),
            remote_port: 9000,
            local_ip: "127.0.0.1".into(),
            local_port: 22,
            domains: alloc::vec!["ssh.example.com".into()],
            ..Default::default()
        });
        let json = msg.encode_body(Codec::Json).unwrap();
        let binary = msg.encode_body(Codec::Binary).unwrap();
        assert!(
            binary.len() * 2 < json.len(),
            "compact binary ({}) should be well under half the JSON size ({})",
            binary.len(),
            json.len()
        );
    }

    #[test]
    fn concatenated_frames_decode_in_order() {
        let first = Message::UdpPacket(UdpPacket {
            content: alloc::vec![1, 2, 3],
            ..Default::default()
        });
        let second = Message::Ping(Ping {
            auth_digest: "aa".into(),
            timestamp: 7,
        });

        let mut buffer = Vec::new();
        first.encode_frame_into(Codec::Binary, &mut buffer).unwrap();
        second.encode_frame_into(Codec::Json, &mut buffer).unwrap();

        let mut input = buffer.as_slice();
        let (Message::UdpPacket(packet), Codec::Binary) =
            Message::decode_frame(&mut input).unwrap().unwrap()
        else {
            panic!("expected a binary datagram");
        };
        assert_eq!(packet.content, [1, 2, 3]);
        let (Message::Ping(ping), Codec::Json) =
            Message::decode_frame(&mut input).unwrap().unwrap()
        else {
            panic!("expected a JSON ping");
        };
        assert_eq!(ping.timestamp, 7);
        assert!(input.is_empty());
    }

    #[test]
    fn incomplete_or_invalid_frames_preserve_input() {
        for codec in [Codec::Json, Codec::Binary] {
            let frame = Message::Ping(Ping::default()).encode_frame(codec).unwrap();
            for end in 0..frame.len() {
                let mut input = &frame[..end];
                assert!(Message::decode_frame(&mut input).unwrap().is_none());
                assert_eq!(input, &frame[..end]);
            }
            let mut invalid = [frame[0], 1, 0, 0, 0, 0xff];
            for tag in [frame[0], 0] {
                invalid[0] = tag;
                let mut input = invalid.as_slice();
                assert!(Message::decode_frame(&mut input).is_err());
                assert_eq!(input, invalid);
            }
        }
    }

    #[test]
    fn oversized_body_rejected() {
        let raw = [b'A', 0xff, 0xff, 0xff, 0xff];
        let mut input = raw.as_slice();
        assert!(matches!(
            Message::decode_frame(&mut input),
            Err(FrameError::TooLarge(u32::MAX))
        ));
        assert_eq!(input, raw);
        let prefix = Message::Ping(Ping::default())
            .encode_frame(Codec::Binary)
            .unwrap();
        for codec in [Codec::Json, Codec::Binary] {
            let kick = |len| {
                Message::KickOut(crate::proto::msg::KickOut {
                    reason: "a".repeat(len),
                })
            };
            // A 64 KiB string uses the same binary length prefix width as a 4 MiB one.
            let overhead = kick(65536).encode_body(codec).unwrap().len() - 65536;
            let max = MAX_FRAME_BODY as usize - overhead;
            let mut bytes = prefix.clone();
            assert!(matches!(
                kick(max + 1).encode_frame_into(codec, &mut bytes),
                Err(FrameError::TooLarge(_))
            ));
            assert_eq!(bytes, prefix);
            kick(max).encode_frame_into(codec, &mut bytes).unwrap();
            assert_eq!(
                bytes.len(),
                prefix.len() + HEADER_LEN + MAX_FRAME_BODY as usize
            );
        }
    }

    #[test]
    fn v1_wire_compatibility() {
        let mut covered = [false; 128];
        for line in include_str!("v1-frames.tsv").lines() {
            let mut fields = line.splitn(3, '\t');
            let tag = fields.next().unwrap().as_bytes()[0];
            let binary = crate::proto::hex::decode(fields.next().unwrap().as_bytes()).unwrap();
            let json = fields.next().unwrap().as_bytes();
            let msg = Message::decode_body(tag, json, Codec::Json).unwrap();
            assert_eq!(msg.encode_frame(Codec::Binary).unwrap(), binary);
            let header = FrameHeader::decode(binary[..HEADER_LEN].try_into().unwrap()).unwrap();
            assert_eq!(
                (header.type_byte, header.len as usize),
                (tag, binary.len() - HEADER_LEN)
            );
            let msg = Message::decode_body(tag, &binary[HEADER_LEN..], header.codec).unwrap();
            assert_eq!(msg.encode_body(Codec::Json).unwrap(), json);
            assert!(!covered[tag as usize]);
            covered[tag as usize] = true;
        }
        for tag in 0..128 {
            assert_eq!(covered[tag as usize], Message::supports(tag));
        }
    }

    #[test]
    fn udp_address_keeps_the_ipv6_interface_scope_in_both_codecs() {
        use core::net::SocketAddr;
        let addr: SocketAddr = "[fe80::abcd%4294967295]:9000".parse().unwrap();
        let message = Message::UdpPacket(UdpPacket::new(vec![1, 2], Some(addr)));
        for codec in [Codec::Json, Codec::Binary] {
            let frame = message.encode_frame(codec).unwrap();
            let Some((Message::UdpPacket(packet), _)) =
                Message::decode_frame(&mut frame.as_slice()).unwrap()
            else {
                panic!("expected a UDP packet");
            };
            assert_eq!(
                packet.remote_addr.and_then(|addr| addr.to_std()),
                Some(addr)
            );
        }
    }

    #[test]
    fn empty_udp_payload_omits_content() {
        let msg = Message::UdpPacket(UdpPacket::default());
        let json = msg.encode_frame(Codec::Json).unwrap();
        let text = core::str::from_utf8(&json[HEADER_LEN..]).unwrap();
        assert_eq!(text, "{}");
    }
}
