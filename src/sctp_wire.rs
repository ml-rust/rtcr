//! RFC 4960 SCTP packet/chunk framing and RFC 8832 DCEP message codecs.

use crate::crypto::crc32c_parts;
use crate::error::{Result, RtcError};

/// SCTP chunk type identifiers (RFC 4960).
pub const CHUNK_DATA: u8 = 0;
/// `INIT` chunk type.
pub const CHUNK_INIT: u8 = 1;
/// `INIT-ACK` chunk type.
pub const CHUNK_INIT_ACK: u8 = 2;
/// `SACK` chunk type.
pub const CHUNK_SACK: u8 = 3;
/// `HEARTBEAT` chunk type.
pub const CHUNK_HEARTBEAT: u8 = 4;
/// `HEARTBEAT-ACK` chunk type.
pub const CHUNK_HEARTBEAT_ACK: u8 = 5;
/// `SHUTDOWN` chunk type.
pub const CHUNK_SHUTDOWN: u8 = 7;
/// `SHUTDOWN-ACK` chunk type.
pub const CHUNK_SHUTDOWN_ACK: u8 = 8;
/// `COOKIE-ECHO` chunk type.
pub const CHUNK_COOKIE_ECHO: u8 = 10;
/// `COOKIE-ACK` chunk type.
pub const CHUNK_COOKIE_ACK: u8 = 11;
/// `SHUTDOWN-COMPLETE` chunk type.
pub const CHUNK_SHUTDOWN_COMPLETE: u8 = 14;

/// Payload Protocol Identifiers for WebRTC DataChannels (RFC 8831).
pub const PPID_DCEP: u32 = 50;
/// UTF-8 string DataChannel message PPID.
pub const PPID_STRING: u32 = 51;
/// Binary DataChannel message PPID.
pub const PPID_BINARY: u32 = 53;

/// DCEP message type: `DATA_CHANNEL_ACK`.
pub const DCEP_ACK: u8 = 0x02;
/// DCEP message type: `DATA_CHANNEL_OPEN`.
pub const DCEP_OPEN: u8 = 0x03;

/// Common header size for SCTP packets.
pub const SCTP_HEADER_LEN: usize = 12;

/// SCTP `DATA` chunk payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataChunk {
    /// Chunk flags (`0x03` = unfragmented complete message).
    pub flags: u8,
    /// Transmission Sequence Number.
    pub tsn: u32,
    /// Stream Identifier (DataChannel ID).
    pub stream_id: u16,
    /// Stream Sequence Number.
    pub stream_seq: u16,
    /// Payload Protocol Identifier (`PPID_*`).
    pub ppid: u32,
    /// User payload bytes.
    pub payload: Vec<u8>,
}

/// SCTP `INIT` / `INIT-ACK` core parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitChunk {
    /// Initiate tag chosen by sender.
    pub initiate_tag: u32,
    /// Advertised receiver window credit.
    pub a_rwnd: u32,
    /// Number of outbound streams.
    pub outbound_streams: u16,
    /// Number of inbound streams.
    pub inbound_streams: u16,
    /// Initial Transmission Sequence Number.
    pub initial_tsn: u32,
    /// Optional raw TLV parameter bytes (for example state cookie in `INIT-ACK`).
    pub params: Vec<u8>,
}

/// SCTP `SACK` chunk payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SackChunk {
    /// Cumulative TSN acknowledged.
    pub cum_tsn_ack: u32,
    /// Advertised receiver window credit.
    pub a_rwnd: u32,
}

/// Supported SCTP chunk variants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SctpChunk {
    /// `DATA` chunk carrying user or DCEP data.
    Data(DataChunk),
    /// `INIT` chunk initiating an association.
    Init(InitChunk),
    /// `INIT-ACK` chunk acknowledging `INIT`.
    InitAck(InitChunk),
    /// `SACK` chunk acknowledging received TSNs.
    Sack(SackChunk),
    /// `HEARTBEAT` chunk carrying opaque info bytes.
    Heartbeat(Vec<u8>),
    /// `HEARTBEAT-ACK` echoing the heartbeat payload.
    HeartbeatAck(Vec<u8>),
    /// `COOKIE-ECHO` carrying the state cookie from `INIT-ACK`.
    CookieEcho(Vec<u8>),
    /// `COOKIE-ACK` completing the 4-way handshake.
    CookieAck,
    /// `SHUTDOWN` carrying cumulative TSN ack.
    Shutdown(u32),
    /// `SHUTDOWN-ACK`.
    ShutdownAck,
    /// `SHUTDOWN-COMPLETE`.
    ShutdownComplete,
}

/// Complete SCTP packet with common header and chunks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SctpPacket {
    /// Source port.
    pub src_port: u16,
    /// Destination port.
    pub dst_port: u16,
    /// Verification tag.
    pub verification_tag: u32,
    /// Ordered list of chunks in this packet.
    pub chunks: Vec<SctpChunk>,
}

impl SctpPacket {
    /// Encodes the packet and fills in the RFC 4960 CRC-32C checksum (little-endian).
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(64);
        out.extend_from_slice(&self.src_port.to_be_bytes());
        out.extend_from_slice(&self.dst_port.to_be_bytes());
        out.extend_from_slice(&self.verification_tag.to_be_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // checksum placeholder

        for chunk in &self.chunks {
            encode_chunk(chunk, &mut out)?;
        }
        let checksum = crc32c_parts(&[&out]);
        out[8..12].copy_from_slice(&checksum.to_le_bytes());
        Ok(out)
    }

    /// Decodes an SCTP packet and checks its CRC-32C checksum.
    pub fn decode(data: &[u8]) -> Result<Self> {
        if data.len() < SCTP_HEADER_LEN {
            return Err(RtcError::short("SCTP header", SCTP_HEADER_LEN, data.len()));
        }
        let expected_crc = u32::from_le_bytes([data[8], data[9], data[10], data[11]]);
        let computed = crc32c_parts(&[&data[..8], &[0, 0, 0, 0], &data[12..]]);
        if computed != expected_crc {
            return Err(RtcError::SctpChecksumMismatch);
        }

        let src_port = u16::from_be_bytes([data[0], data[1]]);
        let dst_port = u16::from_be_bytes([data[2], data[3]]);
        let verification_tag = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);

        let mut chunks = Vec::new();
        let mut offset = SCTP_HEADER_LEN;
        while offset < data.len() {
            if offset + 4 > data.len() {
                return Err(RtcError::InvalidSctp("truncated chunk header".to_owned()));
            }
            let chunk_type = data[offset];
            let chunk_flags = data[offset + 1];
            let chunk_len = usize::from(u16::from_be_bytes([data[offset + 2], data[offset + 3]]));
            if chunk_len < 4 || offset + chunk_len > data.len() {
                return Err(RtcError::InvalidSctp(format!(
                    "invalid chunk length: {chunk_len}"
                )));
            }
            let value = &data[offset + 4..offset + chunk_len];
            chunks.push(decode_chunk(chunk_type, chunk_flags, value)?);
            let padded = (chunk_len + 3) & !3;
            offset += padded;
        }

        Ok(Self {
            src_port,
            dst_port,
            verification_tag,
            chunks,
        })
    }
}

/// DCEP channel reliability type (RFC 8832).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelType {
    /// Reliable and ordered delivery.
    Reliable,
    /// Reliable and unordered delivery.
    ReliableUnordered,
}

impl ChannelType {
    fn to_wire(self) -> u8 {
        match self {
            Self::Reliable => 0x00,
            Self::ReliableUnordered => 0x80,
        }
    }

    fn from_wire(val: u8) -> Result<Self> {
        match val {
            0x00 => Ok(Self::Reliable),
            0x80 => Ok(Self::ReliableUnordered),
            other => Err(RtcError::InvalidDataChannel(format!(
                "unsupported channel type: {other:#x}"
            ))),
        }
    }
}

/// RFC 8832 `DATA_CHANNEL_OPEN` message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataChannelOpen {
    /// Reliability/ordering mode.
    pub channel_type: ChannelType,
    /// Priority value.
    pub priority: u16,
    /// Reliability parameter (0 for reliable).
    pub reliability_param: u32,
    /// UTF-8 channel label.
    pub label: String,
    /// Optional subprotocol name.
    pub protocol: String,
}

impl DataChannelOpen {
    /// Encodes `DATA_CHANNEL_OPEN` to wire bytes.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let label = self.label.as_bytes();
        let proto = self.protocol.as_bytes();
        let label_len = u16::try_from(label.len())
            .map_err(|_| RtcError::InvalidDataChannel("label exceeds u16 length".to_owned()))?;
        let proto_len = u16::try_from(proto.len())
            .map_err(|_| RtcError::InvalidDataChannel("protocol exceeds u16 length".to_owned()))?;
        let mut out = Vec::with_capacity(12 + label.len() + proto.len());
        out.push(DCEP_OPEN);
        out.push(self.channel_type.to_wire());
        out.extend_from_slice(&self.priority.to_be_bytes());
        out.extend_from_slice(&self.reliability_param.to_be_bytes());
        out.extend_from_slice(&label_len.to_be_bytes());
        out.extend_from_slice(&proto_len.to_be_bytes());
        out.extend_from_slice(label);
        out.extend_from_slice(proto);
        Ok(out)
    }

    /// Decodes `DATA_CHANNEL_OPEN` from wire bytes.
    pub fn decode(data: &[u8]) -> Result<Self> {
        if data.len() < 12 {
            return Err(RtcError::short("DCEP OPEN", 12, data.len()));
        }
        if data[0] != DCEP_OPEN {
            return Err(RtcError::InvalidDataChannel(format!(
                "expected DCEP OPEN (0x03), got {:#x}",
                data[0]
            )));
        }
        let channel_type = ChannelType::from_wire(data[1])?;
        let priority = u16::from_be_bytes([data[2], data[3]]);
        let reliability_param = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
        let label_len = usize::from(u16::from_be_bytes([data[8], data[9]]));
        let proto_len = usize::from(u16::from_be_bytes([data[10], data[11]]));
        if data.len() < 12 + label_len + proto_len {
            return Err(RtcError::short(
                "DCEP OPEN strings",
                12 + label_len + proto_len,
                data.len(),
            ));
        }
        let label = std::str::from_utf8(&data[12..12 + label_len])
            .map_err(|_| RtcError::InvalidDataChannel("non-UTF8 label".to_owned()))?
            .to_owned();
        let protocol = std::str::from_utf8(&data[12 + label_len..12 + label_len + proto_len])
            .map_err(|_| RtcError::InvalidDataChannel("non-UTF8 protocol".to_owned()))?
            .to_owned();
        Ok(Self {
            channel_type,
            priority,
            reliability_param,
            label,
            protocol,
        })
    }
}

fn encode_chunk(chunk: &SctpChunk, out: &mut Vec<u8>) -> Result<()> {
    let (chunk_type, flags, value) = match chunk {
        SctpChunk::Data(d) => {
            let mut v = Vec::with_capacity(12 + d.payload.len());
            v.extend_from_slice(&d.tsn.to_be_bytes());
            v.extend_from_slice(&d.stream_id.to_be_bytes());
            v.extend_from_slice(&d.stream_seq.to_be_bytes());
            v.extend_from_slice(&d.ppid.to_be_bytes());
            v.extend_from_slice(&d.payload);
            (CHUNK_DATA, d.flags, v)
        }
        SctpChunk::Init(i) => (CHUNK_INIT, 0, encode_init(i)),
        SctpChunk::InitAck(i) => (CHUNK_INIT_ACK, 0, encode_init(i)),
        SctpChunk::Sack(s) => {
            let mut v = Vec::with_capacity(12);
            v.extend_from_slice(&s.cum_tsn_ack.to_be_bytes());
            v.extend_from_slice(&s.a_rwnd.to_be_bytes());
            v.extend_from_slice(&0u16.to_be_bytes()); // num gap ack blocks
            v.extend_from_slice(&0u16.to_be_bytes()); // num duplicate tsns
            (CHUNK_SACK, 0, v)
        }
        SctpChunk::Heartbeat(info) => (CHUNK_HEARTBEAT, 0, info.clone()),
        SctpChunk::HeartbeatAck(info) => (CHUNK_HEARTBEAT_ACK, 0, info.clone()),
        SctpChunk::CookieEcho(cookie) => (CHUNK_COOKIE_ECHO, 0, cookie.clone()),
        SctpChunk::CookieAck => (CHUNK_COOKIE_ACK, 0, Vec::new()),
        SctpChunk::Shutdown(tsn) => (CHUNK_SHUTDOWN, 0, tsn.to_be_bytes().to_vec()),
        SctpChunk::ShutdownAck => (CHUNK_SHUTDOWN_ACK, 0, Vec::new()),
        SctpChunk::ShutdownComplete => (CHUNK_SHUTDOWN_COMPLETE, 0, Vec::new()),
    };

    let len = u16::try_from(4 + value.len())
        .map_err(|_| RtcError::InvalidSctp("SCTP chunk length exceeds u16".to_owned()))?;
    out.push(chunk_type);
    out.push(flags);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&value);
    let pad = (4 - (usize::from(len) % 4)) % 4;
    out.extend(std::iter::repeat_n(0u8, pad));
    Ok(())
}

fn encode_init(i: &InitChunk) -> Vec<u8> {
    let mut v = Vec::with_capacity(16 + i.params.len());
    v.extend_from_slice(&i.initiate_tag.to_be_bytes());
    v.extend_from_slice(&i.a_rwnd.to_be_bytes());
    v.extend_from_slice(&i.outbound_streams.to_be_bytes());
    v.extend_from_slice(&i.inbound_streams.to_be_bytes());
    v.extend_from_slice(&i.initial_tsn.to_be_bytes());
    v.extend_from_slice(&i.params);
    v
}

fn decode_chunk(chunk_type: u8, flags: u8, val: &[u8]) -> Result<SctpChunk> {
    match chunk_type {
        CHUNK_DATA => {
            if val.len() < 12 {
                return Err(RtcError::short("SCTP DATA chunk", 12, val.len()));
            }
            Ok(SctpChunk::Data(DataChunk {
                flags,
                tsn: u32::from_be_bytes([val[0], val[1], val[2], val[3]]),
                stream_id: u16::from_be_bytes([val[4], val[5]]),
                stream_seq: u16::from_be_bytes([val[6], val[7]]),
                ppid: u32::from_be_bytes([val[8], val[9], val[10], val[11]]),
                payload: val[12..].to_vec(),
            }))
        }
        CHUNK_INIT => Ok(SctpChunk::Init(decode_init(val)?)),
        CHUNK_INIT_ACK => Ok(SctpChunk::InitAck(decode_init(val)?)),
        CHUNK_SACK => {
            if val.len() < 12 {
                return Err(RtcError::short("SCTP SACK chunk", 12, val.len()));
            }
            Ok(SctpChunk::Sack(SackChunk {
                cum_tsn_ack: u32::from_be_bytes([val[0], val[1], val[2], val[3]]),
                a_rwnd: u32::from_be_bytes([val[4], val[5], val[6], val[7]]),
            }))
        }
        CHUNK_HEARTBEAT => Ok(SctpChunk::Heartbeat(val.to_vec())),
        CHUNK_HEARTBEAT_ACK => Ok(SctpChunk::HeartbeatAck(val.to_vec())),
        CHUNK_COOKIE_ECHO => Ok(SctpChunk::CookieEcho(val.to_vec())),
        CHUNK_COOKIE_ACK => Ok(SctpChunk::CookieAck),
        CHUNK_SHUTDOWN => {
            if val.len() < 4 {
                return Err(RtcError::short("SCTP SHUTDOWN chunk", 4, val.len()));
            }
            Ok(SctpChunk::Shutdown(u32::from_be_bytes([
                val[0], val[1], val[2], val[3],
            ])))
        }
        CHUNK_SHUTDOWN_ACK => Ok(SctpChunk::ShutdownAck),
        CHUNK_SHUTDOWN_COMPLETE => Ok(SctpChunk::ShutdownComplete),
        other => Err(RtcError::InvalidSctp(format!(
            "unknown chunk type: {other}"
        ))),
    }
}

fn decode_init(val: &[u8]) -> Result<InitChunk> {
    if val.len() < 16 {
        return Err(RtcError::short("SCTP INIT chunk", 16, val.len()));
    }
    Ok(InitChunk {
        initiate_tag: u32::from_be_bytes([val[0], val[1], val[2], val[3]]),
        a_rwnd: u32::from_be_bytes([val[4], val[5], val[6], val[7]]),
        outbound_streams: u16::from_be_bytes([val[8], val[9]]),
        inbound_streams: u16::from_be_bytes([val[10], val[11]]),
        initial_tsn: u32::from_be_bytes([val[12], val[13], val[14], val[15]]),
        params: val[16..].to_vec(),
    })
}
