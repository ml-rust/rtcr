//! RFC 3550 RTP packet encoder/decoder with RFC 8285 1-byte header extensions.

use crate::error::{Result, RtcError};

/// RFC 8285 1-byte header extension profile identifier.
pub const ONE_BYTE_EXT_PROFILE: u16 = 0xBEDE;

/// One RFC 8285 1-byte RTP header extension element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtpExtension {
    /// Local extension ID (`1..=14`).
    pub id: u8,
    /// Extension value bytes (`1..=16` bytes for 1-byte header format).
    pub data: Vec<u8>,
}

/// Decoded or constructed RTP packet (RFC 3550).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtpPacket {
    /// RTP version (must be `2`).
    pub version: u8,
    /// Padding flag.
    pub padding: bool,
    /// Marker bit.
    pub marker: bool,
    /// 7-bit payload type.
    pub payload_type: u8,
    /// 16-bit sequence number.
    pub sequence_number: u16,
    /// 32-bit media timestamp.
    pub timestamp: u32,
    /// 32-bit synchronization source identifier.
    pub ssrc: u32,
    /// Contributing source identifiers (up to 15).
    pub csrcs: Vec<u32>,
    /// Optional 1-byte header extensions (RFC 8285).
    pub extensions: Vec<RtpExtension>,
    /// Media payload bytes.
    pub payload: Vec<u8>,
}

impl RtpPacket {
    /// Creates a new RTP v2 packet with the given header fields and payload.
    pub fn new(
        payload_type: u8,
        sequence_number: u16,
        timestamp: u32,
        ssrc: u32,
        payload: Vec<u8>,
    ) -> Self {
        Self {
            version: 2,
            padding: false,
            marker: false,
            payload_type: payload_type & 0x7F,
            sequence_number,
            timestamp,
            ssrc,
            csrcs: Vec::new(),
            extensions: Vec::new(),
            payload,
        }
    }

    /// Returns `true` if `data` appears to be an RTP/RTCP packet (version 2).
    pub fn is_rtp_or_rtcp(data: &[u8]) -> bool {
        data.len() >= 12 && (data[0] >> 6) == 2
    }

    /// Returns `true` if `data` has an RTCP payload type (`192..=223` in byte 1).
    pub fn is_rtcp(data: &[u8]) -> bool {
        Self::is_rtp_or_rtcp(data) && (64..=95).contains(&(data[1] & 0x7F))
    }

    /// Attaches a 16-bit TWCC transport-wide sequence number extension using `ext_id`.
    pub fn set_twcc_seq(&mut self, ext_id: u8, twcc_seq: u16) {
        self.extensions.retain(|e| e.id != ext_id);
        self.extensions.push(RtpExtension {
            id: ext_id,
            data: twcc_seq.to_be_bytes().to_vec(),
        });
    }

    /// Reads a 16-bit TWCC transport-wide sequence number from extension `ext_id`.
    pub fn twcc_seq(&self, ext_id: u8) -> Option<u16> {
        self.extensions.iter().find_map(|e| {
            if e.id == ext_id && e.data.len() == 2 {
                Some(u16::from_be_bytes([e.data[0], e.data[1]]))
            } else {
                None
            }
        })
    }

    /// Encodes the RTP packet into wire bytes.
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.csrcs.len() > 15 {
            return Err(RtcError::InvalidRtp("more than 15 CSRCs".to_owned()));
        }
        let mut ext_bytes = Vec::new();
        if !self.extensions.is_empty() {
            for ext in &self.extensions {
                if ext.id == 0 || ext.id > 14 {
                    return Err(RtcError::InvalidRtp(format!(
                        "1-byte extension id out of range: {}",
                        ext.id
                    )));
                }
                if ext.data.is_empty() || ext.data.len() > 16 {
                    return Err(RtcError::InvalidRtp(format!(
                        "1-byte extension data length out of range: {}",
                        ext.data.len()
                    )));
                }
                let header = (ext.id << 4) | ((ext.data.len() as u8) - 1);
                ext_bytes.push(header);
                ext_bytes.extend_from_slice(&ext.data);
            }
            while (ext_bytes.len() % 4) != 0 {
                ext_bytes.push(0);
            }
        }

        let has_ext = !ext_bytes.is_empty();
        let mut out = Vec::with_capacity(
            12 + self.csrcs.len() * 4
                + if has_ext { 4 + ext_bytes.len() } else { 0 }
                + self.payload.len(),
        );
        let b0 = ((self.version & 0x03) << 6)
            | if self.padding { 0x20 } else { 0 }
            | if has_ext { 0x10 } else { 0 }
            | (self.csrcs.len() as u8 & 0x0F);
        let b1 = if self.marker { 0x80 } else { 0 } | (self.payload_type & 0x7F);
        out.push(b0);
        out.push(b1);
        out.extend_from_slice(&self.sequence_number.to_be_bytes());
        out.extend_from_slice(&self.timestamp.to_be_bytes());
        out.extend_from_slice(&self.ssrc.to_be_bytes());
        for csrc in &self.csrcs {
            out.extend_from_slice(&csrc.to_be_bytes());
        }
        if has_ext {
            let ext_words = u16::try_from(ext_bytes.len() / 4)
                .map_err(|_| RtcError::InvalidRtp("RTP extension block too large".to_owned()))?;
            out.extend_from_slice(&ONE_BYTE_EXT_PROFILE.to_be_bytes());
            out.extend_from_slice(&ext_words.to_be_bytes());
            out.extend_from_slice(&ext_bytes);
        }
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    /// Decodes an RTP packet from raw wire bytes.
    pub fn decode(data: &[u8]) -> Result<Self> {
        if data.len() < 12 {
            return Err(RtcError::short("RTP header", 12, data.len()));
        }
        let version = data[0] >> 6;
        if version != 2 {
            return Err(RtcError::InvalidRtp(format!(
                "unsupported RTP version: {version}"
            )));
        }
        let padding = (data[0] & 0x20) != 0;
        let has_ext = (data[0] & 0x10) != 0;
        let cc = usize::from(data[0] & 0x0F);
        let marker = (data[1] & 0x80) != 0;
        let payload_type = data[1] & 0x7F;
        let sequence_number = u16::from_be_bytes([data[2], data[3]]);
        let timestamp = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
        let ssrc = u32::from_be_bytes([data[8], data[9], data[10], data[11]]);

        let mut offset = 12;
        if data.len() < offset + cc * 4 {
            return Err(RtcError::short(
                "RTP CSRC list",
                offset + cc * 4,
                data.len(),
            ));
        }
        let mut csrcs = Vec::with_capacity(cc);
        for _ in 0..cc {
            let csrc = u32::from_be_bytes([
                data[offset],
                data[offset + 1],
                data[offset + 2],
                data[offset + 3],
            ]);
            csrcs.push(csrc);
            offset += 4;
        }

        let mut extensions = Vec::new();
        if has_ext {
            if data.len() < offset + 4 {
                return Err(RtcError::short(
                    "RTP extension header",
                    offset + 4,
                    data.len(),
                ));
            }
            let profile = u16::from_be_bytes([data[offset], data[offset + 1]]);
            let words = usize::from(u16::from_be_bytes([data[offset + 2], data[offset + 3]]));
            offset += 4;
            let ext_len = words * 4;
            if data.len() < offset + ext_len {
                return Err(RtcError::short(
                    "RTP extension body",
                    offset + ext_len,
                    data.len(),
                ));
            }
            if profile == ONE_BYTE_EXT_PROFILE {
                extensions = decode_one_byte_extensions(&data[offset..offset + ext_len])?;
            }
            offset += ext_len;
        }

        let mut payload_end = data.len();
        if padding {
            let pad_len = usize::from(*data.last().ok_or_else(|| {
                RtcError::InvalidRtp("padding flag set on empty packet".to_owned())
            })?);
            if pad_len == 0 || offset + pad_len > payload_end {
                return Err(RtcError::InvalidRtp(format!(
                    "invalid padding length: {pad_len}"
                )));
            }
            payload_end -= pad_len;
        }

        Ok(Self {
            version,
            padding,
            marker,
            payload_type,
            sequence_number,
            timestamp,
            ssrc,
            csrcs,
            extensions,
            payload: data[offset..payload_end].to_vec(),
        })
    }
}

fn decode_one_byte_extensions(buf: &[u8]) -> Result<Vec<RtpExtension>> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < buf.len() {
        let header = buf[i];
        if header == 0 {
            i += 1;
            continue;
        }
        let id = header >> 4;
        if id == 0 {
            return Err(RtcError::InvalidRtp(
                "reserved 1-byte RTP extension id 0".to_owned(),
            ));
        }
        if id == 15 {
            break;
        }
        let len = usize::from(header & 0x0F) + 1;
        i += 1;
        if i + len > buf.len() {
            return Err(RtcError::InvalidRtp(
                "truncated 1-byte RTP extension".to_owned(),
            ));
        }
        out.push(RtpExtension {
            id,
            data: buf[i..i + len].to_vec(),
        });
        i += len;
    }
    Ok(out)
}
