//! RFC 5389 STUN message encoder and decoder with ICE attributes.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::crypto::{constant_time_eq, crc32, hmac_sha1};
use crate::error::{Result, RtcError};

/// RFC 5389 STUN magic cookie.
pub const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
/// STUN header length in bytes.
pub const STUN_HEADER_LEN: usize = 20;
/// XOR mask applied to STUN `FINGERPRINT` CRC-32 values.
pub const STUN_FINGERPRINT_XOR: u32 = 0x5354_554E;

/// STUN message type constants.
pub const STUN_BINDING_REQUEST: u16 = 0x0001;
/// STUN Binding Success Response message type.
pub const STUN_BINDING_RESPONSE: u16 = 0x0101;
/// STUN Binding Error Response message type.
pub const STUN_BINDING_ERROR: u16 = 0x0111;

const ATTR_USERNAME: u16 = 0x0006;
const ATTR_MESSAGE_INTEGRITY: u16 = 0x0008;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
const ATTR_PRIORITY: u16 = 0x0024;
const ATTR_USE_CANDIDATE: u16 = 0x0025;
const ATTR_ICE_CONTROLLED: u16 = 0x8029;
const ATTR_ICE_CONTROLLING: u16 = 0x802A;
const ATTR_FINGERPRINT: u16 = 0x8028;

/// High-level STUN message class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StunClass {
    /// Request (`0b00`).
    Request,
    /// Success response (`0b10`).
    SuccessResponse,
    /// Error response (`0b11`).
    ErrorResponse,
    /// Indication (`0b01`).
    Indication,
}

/// Supported STUN attributes (RFC 5389 & RFC 8445).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StunAttribute {
    /// `USERNAME` (0x0006).
    Username(String),
    /// `XOR-MAPPED-ADDRESS` (0x0020) supporting IPv4 and IPv6.
    XorMappedAddress(SocketAddr),
    /// `PRIORITY` (0x0024).
    Priority(u32),
    /// `USE-CANDIDATE` (0x0025) flag attribute.
    UseCandidate,
    /// `ICE-CONTROLLED` (0x8029) tie-breaker value.
    IceControlled(u64),
    /// `ICE-CONTROLLING` (0x802A) tie-breaker value.
    IceControlling(u64),
    /// `MESSAGE-INTEGRITY` (0x0008) HMAC-SHA1 tag.
    MessageIntegrity([u8; 20]),
    /// `FINGERPRINT` (0x8028) CRC-32 XOR `0x5354554E`.
    Fingerprint(u32),
    /// Preserved unknown attribute type and raw value bytes.
    Unknown {
        /// Attribute type identifier.
        attr_type: u16,
        /// Raw attribute payload.
        value: Vec<u8>,
    },
}

/// Decoded or constructed STUN message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StunMessage {
    /// 14-bit STUN message type (class + method).
    pub msg_type: u16,
    /// 96-bit transaction identifier.
    pub transaction_id: [u8; 12],
    /// Ordered list of attributes.
    pub attributes: Vec<StunAttribute>,
}

impl StunMessage {
    /// Creates a new STUN Binding Request.
    pub fn binding_request(transaction_id: [u8; 12]) -> Self {
        Self {
            msg_type: STUN_BINDING_REQUEST,
            transaction_id,
            attributes: Vec::new(),
        }
    }

    /// Creates a new STUN Binding Success Response.
    pub fn binding_response(transaction_id: [u8; 12]) -> Self {
        Self {
            msg_type: STUN_BINDING_RESPONSE,
            transaction_id,
            attributes: Vec::new(),
        }
    }

    /// Returns the STUN message class encoded in `msg_type`.
    pub fn class(&self) -> StunClass {
        let bits = ((self.msg_type & 0x0100) >> 7) | ((self.msg_type & 0x0010) >> 4);
        match bits {
            0 => StunClass::Request,
            1 => StunClass::Indication,
            2 => StunClass::SuccessResponse,
            _ => StunClass::ErrorResponse,
        }
    }

    /// Returns `true` if `data` begins with a plausible RFC 5389 STUN header.
    pub fn is_stun(data: &[u8]) -> bool {
        data.len() >= STUN_HEADER_LEN
            && (data[0] & 0xC0) == 0
            && u32::from_be_bytes([data[4], data[5], data[6], data[7]]) == STUN_MAGIC_COOKIE
    }

    /// Appends an attribute to the message.
    pub fn push_attr(&mut self, attr: StunAttribute) {
        self.attributes.push(attr);
    }

    /// Returns the first `XOR-MAPPED-ADDRESS` attribute, if present.
    pub fn xor_mapped_address(&self) -> Option<SocketAddr> {
        self.attributes.iter().find_map(|a| match a {
            StunAttribute::XorMappedAddress(addr) => Some(*addr),
            _ => None,
        })
    }

    /// Returns the first `USERNAME` attribute, if present.
    pub fn username(&self) -> Option<&str> {
        self.attributes.iter().find_map(|a| match a {
            StunAttribute::Username(u) => Some(u.as_str()),
            _ => None,
        })
    }

    /// Returns whether `USE-CANDIDATE` is present.
    pub fn has_use_candidate(&self) -> bool {
        self.attributes
            .iter()
            .any(|a| matches!(a, StunAttribute::UseCandidate))
    }

    /// Returns the first `PRIORITY` attribute, if present.
    pub fn priority(&self) -> Option<u32> {
        self.attributes.iter().find_map(|a| match a {
            StunAttribute::Priority(p) => Some(*p),
            _ => None,
        })
    }

    /// Encodes the message without appending `MESSAGE-INTEGRITY` or `FINGERPRINT`.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut body = Vec::new();
        for attr in &self.attributes {
            encode_attribute(attr, &self.transaction_id, &mut body)?;
        }
        let body_len = u16::try_from(body.len()).map_err(|_| {
            RtcError::InvalidStun("STUN message body exceeds u16 length".to_owned())
        })?;
        let mut out = Vec::with_capacity(STUN_HEADER_LEN + body.len());
        out.extend_from_slice(&self.msg_type.to_be_bytes());
        out.extend_from_slice(&body_len.to_be_bytes());
        out.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
        out.extend_from_slice(&self.transaction_id);
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// Encodes the message, appending `MESSAGE-INTEGRITY` (HMAC-SHA1) and `FINGERPRINT` (CRC-32).
    pub fn encode_with_integrity_and_fingerprint(&self, key: &[u8]) -> Result<Vec<u8>> {
        let mut body = Vec::new();
        for attr in &self.attributes {
            if matches!(
                attr,
                StunAttribute::MessageIntegrity(_) | StunAttribute::Fingerprint(_)
            ) {
                continue;
            }
            encode_attribute(attr, &self.transaction_id, &mut body)?;
        }

        // RFC 5389 §15.4: length covers up to and including MESSAGE-INTEGRITY (24 bytes).
        let len_with_mi = body
            .len()
            .checked_add(24)
            .and_then(|n| u16::try_from(n).ok())
            .ok_or_else(|| RtcError::InvalidStun("STUN message length exceeds u16".to_owned()))?;
        // RFC 5389 §15.5: length including FINGERPRINT (8 bytes).
        let len_with_fp = len_with_mi.checked_add(8).ok_or_else(|| {
            RtcError::InvalidStun("STUN message length with FINGERPRINT exceeds u16".to_owned())
        })?;

        let mut out = Vec::with_capacity(STUN_HEADER_LEN + body.len() + 24 + 8);
        out.extend_from_slice(&self.msg_type.to_be_bytes());
        out.extend_from_slice(&len_with_mi.to_be_bytes());
        out.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
        out.extend_from_slice(&self.transaction_id);
        out.extend_from_slice(&body);

        let tag = hmac_sha1(key, &out);
        out.extend_from_slice(&ATTR_MESSAGE_INTEGRITY.to_be_bytes());
        out.extend_from_slice(&20u16.to_be_bytes());
        out.extend_from_slice(&tag);

        out[2..4].copy_from_slice(&len_with_fp.to_be_bytes());
        let fp = crc32(&out) ^ STUN_FINGERPRINT_XOR;
        out.extend_from_slice(&ATTR_FINGERPRINT.to_be_bytes());
        out.extend_from_slice(&4u16.to_be_bytes());
        out.extend_from_slice(&fp.to_be_bytes());
        Ok(out)
    }

    /// Decodes a STUN message from raw wire bytes.
    pub fn decode(data: &[u8]) -> Result<Self> {
        if data.len() < STUN_HEADER_LEN {
            return Err(RtcError::short("STUN header", STUN_HEADER_LEN, data.len()));
        }
        if (data[0] & 0xC0) != 0 {
            return Err(RtcError::InvalidStun(
                "top two bits must be zero".to_owned(),
            ));
        }
        let cookie = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
        if cookie != STUN_MAGIC_COOKIE {
            return Err(RtcError::InvalidStun(format!(
                "bad magic cookie: {cookie:#x}"
            )));
        }
        let msg_type = u16::from_be_bytes([data[0], data[1]]);
        let msg_len = usize::from(u16::from_be_bytes([data[2], data[3]]));
        if (msg_len % 4) != 0 {
            return Err(RtcError::InvalidStun(
                "length not a multiple of 4".to_owned(),
            ));
        }
        let total = STUN_HEADER_LEN + msg_len;
        if data.len() < total {
            return Err(RtcError::short("STUN payload", total, data.len()));
        }
        let mut transaction_id = [0u8; 12];
        transaction_id.copy_from_slice(&data[8..20]);

        let attributes = decode_attributes(&data[STUN_HEADER_LEN..total], &transaction_id)?;
        Ok(Self {
            msg_type,
            transaction_id,
            attributes,
        })
    }

    /// Checks the `FINGERPRINT` CRC-32 attribute on raw STUN wire bytes.
    pub fn verify_fingerprint(data: &[u8]) -> Result<()> {
        if data.len() < STUN_HEADER_LEN + 8 {
            return Err(RtcError::short(
                "STUN FINGERPRINT",
                STUN_HEADER_LEN + 8,
                data.len(),
            ));
        }
        let msg_len = usize::from(u16::from_be_bytes([data[2], data[3]]));
        let total = STUN_HEADER_LEN + msg_len;
        if data.len() < total || msg_len < 8 {
            return Err(RtcError::InvalidStun(
                "missing FINGERPRINT attribute".to_owned(),
            ));
        }
        let fp_offset = total - 8;
        let attr_type = u16::from_be_bytes([data[fp_offset], data[fp_offset + 1]]);
        let attr_len = u16::from_be_bytes([data[fp_offset + 2], data[fp_offset + 3]]);
        if attr_type != ATTR_FINGERPRINT || attr_len != 4 {
            return Err(RtcError::InvalidStun(
                "final attribute is not FINGERPRINT".to_owned(),
            ));
        }
        let got = u32::from_be_bytes([
            data[fp_offset + 4],
            data[fp_offset + 5],
            data[fp_offset + 6],
            data[fp_offset + 7],
        ]);
        let expected = crc32(&data[..fp_offset]) ^ STUN_FINGERPRINT_XOR;
        if got != expected {
            return Err(RtcError::StunFingerprintMismatch);
        }
        Ok(())
    }

    /// Checks the `MESSAGE-INTEGRITY` HMAC-SHA1 attribute on raw STUN wire bytes.
    pub fn verify_integrity(data: &[u8], key: &[u8]) -> Result<()> {
        if data.len() < STUN_HEADER_LEN {
            return Err(RtcError::short("STUN header", STUN_HEADER_LEN, data.len()));
        }
        if (data[0] & 0xC0) != 0 {
            return Err(RtcError::InvalidStun(
                "top two bits must be zero".to_owned(),
            ));
        }
        let msg_len = usize::from(u16::from_be_bytes([data[2], data[3]]));
        if (msg_len % 4) != 0 {
            return Err(RtcError::InvalidStun(
                "length not a multiple of 4".to_owned(),
            ));
        }
        let total = STUN_HEADER_LEN + msg_len;
        if data.len() < total {
            return Err(RtcError::short("STUN payload", total, data.len()));
        }

        let mut offset = STUN_HEADER_LEN;
        while offset + 4 <= total {
            let attr_type = u16::from_be_bytes([data[offset], data[offset + 1]]);
            let attr_len = usize::from(u16::from_be_bytes([data[offset + 2], data[offset + 3]]));
            let padded = (attr_len + 3) & !3;
            if offset + 4 + padded > total {
                return Err(RtcError::InvalidStun("truncated attribute".to_owned()));
            }
            if attr_type == ATTR_MESSAGE_INTEGRITY {
                if attr_len != 20 {
                    return Err(RtcError::InvalidStun(
                        "bad MESSAGE-INTEGRITY length".to_owned(),
                    ));
                }
                let mut prefix = data[..offset].to_vec();
                let adjusted_len = u16::try_from(offset - STUN_HEADER_LEN + 24).map_err(|_| {
                    RtcError::InvalidStun("MESSAGE-INTEGRITY adjusted length overflow".to_owned())
                })?;
                prefix[2..4].copy_from_slice(&adjusted_len.to_be_bytes());
                let expected = hmac_sha1(key, &prefix);
                let got = &data[offset + 4..offset + 24];
                if !constant_time_eq(&expected, got) {
                    return Err(RtcError::StunIntegrityMismatch);
                }
                return Ok(());
            }
            offset += 4 + padded;
        }
        Err(RtcError::InvalidStun(
            "missing MESSAGE-INTEGRITY".to_owned(),
        ))
    }
}

fn decode_attributes(buf: &[u8], tx_id: &[u8; 12]) -> Result<Vec<StunAttribute>> {
    let mut attrs = Vec::new();
    let mut offset = 0;
    while offset < buf.len() {
        if offset + 4 > buf.len() {
            return Err(RtcError::InvalidStun(
                "truncated attribute header".to_owned(),
            ));
        }
        let attr_type = u16::from_be_bytes([buf[offset], buf[offset + 1]]);
        let attr_len = usize::from(u16::from_be_bytes([buf[offset + 2], buf[offset + 3]]));
        let start = offset + 4;
        let end = start + attr_len;
        let padded = (attr_len + 3) & !3;
        if end > buf.len() || start + padded > buf.len() {
            return Err(RtcError::InvalidStun(
                "truncated attribute value".to_owned(),
            ));
        }
        let val = &buf[start..end];
        let attr = match attr_type {
            ATTR_USERNAME => {
                let s = std::str::from_utf8(val)
                    .map_err(|_| RtcError::InvalidStun("non-UTF8 USERNAME".to_owned()))?;
                StunAttribute::Username(s.to_owned())
            }
            ATTR_XOR_MAPPED_ADDRESS => decode_xor_mapped_address(val, tx_id)?,
            ATTR_PRIORITY => {
                if val.len() != 4 {
                    return Err(RtcError::InvalidStun("PRIORITY must be 4 bytes".to_owned()));
                }
                StunAttribute::Priority(u32::from_be_bytes([val[0], val[1], val[2], val[3]]))
            }
            ATTR_USE_CANDIDATE => StunAttribute::UseCandidate,
            ATTR_ICE_CONTROLLED => {
                if val.len() != 8 {
                    return Err(RtcError::InvalidStun(
                        "ICE-CONTROLLED must be 8 bytes".to_owned(),
                    ));
                }
                let bytes = [
                    val[0], val[1], val[2], val[3], val[4], val[5], val[6], val[7],
                ];
                StunAttribute::IceControlled(u64::from_be_bytes(bytes))
            }
            ATTR_ICE_CONTROLLING => {
                if val.len() != 8 {
                    return Err(RtcError::InvalidStun(
                        "ICE-CONTROLLING must be 8 bytes".to_owned(),
                    ));
                }
                let bytes = [
                    val[0], val[1], val[2], val[3], val[4], val[5], val[6], val[7],
                ];
                StunAttribute::IceControlling(u64::from_be_bytes(bytes))
            }
            ATTR_MESSAGE_INTEGRITY => {
                if val.len() != 20 {
                    return Err(RtcError::InvalidStun(
                        "MESSAGE-INTEGRITY must be 20 bytes".to_owned(),
                    ));
                }
                let mut tag = [0u8; 20];
                tag.copy_from_slice(val);
                StunAttribute::MessageIntegrity(tag)
            }
            ATTR_FINGERPRINT => {
                if val.len() != 4 {
                    return Err(RtcError::InvalidStun(
                        "FINGERPRINT must be 4 bytes".to_owned(),
                    ));
                }
                StunAttribute::Fingerprint(u32::from_be_bytes([val[0], val[1], val[2], val[3]]))
            }
            _ => StunAttribute::Unknown {
                attr_type,
                value: val.to_vec(),
            },
        };
        attrs.push(attr);
        offset = start + padded;
    }
    Ok(attrs)
}

fn decode_xor_mapped_address(val: &[u8], tx_id: &[u8; 12]) -> Result<StunAttribute> {
    if val.len() < 4 {
        return Err(RtcError::InvalidStun(
            "XOR-MAPPED-ADDRESS too short".to_owned(),
        ));
    }
    let cookie = STUN_MAGIC_COOKIE.to_be_bytes();
    let family = val[1];
    let xport = u16::from_be_bytes([val[2], val[3]]);
    let port = xport ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
    match family {
        0x01 => {
            if val.len() != 8 {
                return Err(RtcError::InvalidStun(
                    "IPv4 XOR-MAPPED-ADDRESS must be 8 bytes".to_owned(),
                ));
            }
            let octets = [
                val[4] ^ cookie[0],
                val[5] ^ cookie[1],
                val[6] ^ cookie[2],
                val[7] ^ cookie[3],
            ];
            Ok(StunAttribute::XorMappedAddress(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::from(octets)),
                port,
            )))
        }
        0x02 => {
            if val.len() != 20 {
                return Err(RtcError::InvalidStun(
                    "IPv6 XOR-MAPPED-ADDRESS must be 20 bytes".to_owned(),
                ));
            }
            let mut octets = [0u8; 16];
            for i in 0..4 {
                octets[i] = val[4 + i] ^ cookie[i];
            }
            for i in 0..12 {
                octets[4 + i] = val[8 + i] ^ tx_id[i];
            }
            Ok(StunAttribute::XorMappedAddress(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(octets)),
                port,
            )))
        }
        other => Err(RtcError::InvalidStun(format!(
            "unknown address family: {other:#x}"
        ))),
    }
}

fn encode_attribute(attr: &StunAttribute, tx_id: &[u8; 12], out: &mut Vec<u8>) -> Result<()> {
    match attr {
        StunAttribute::Username(u) => write_tlv(out, ATTR_USERNAME, u.as_bytes()),
        StunAttribute::XorMappedAddress(addr) => {
            let mut val = Vec::with_capacity(20);
            let cookie = STUN_MAGIC_COOKIE.to_be_bytes();
            let xport = addr.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
            match addr.ip() {
                IpAddr::V4(ip) => {
                    val.push(0);
                    val.push(0x01);
                    val.extend_from_slice(&xport.to_be_bytes());
                    let octets = ip.octets();
                    for i in 0..4 {
                        val.push(octets[i] ^ cookie[i]);
                    }
                }
                IpAddr::V6(ip) => {
                    val.push(0);
                    val.push(0x02);
                    val.extend_from_slice(&xport.to_be_bytes());
                    let octets = ip.octets();
                    for i in 0..4 {
                        val.push(octets[i] ^ cookie[i]);
                    }
                    for i in 0..12 {
                        val.push(octets[4 + i] ^ tx_id[i]);
                    }
                }
            }
            write_tlv(out, ATTR_XOR_MAPPED_ADDRESS, &val)
        }
        StunAttribute::Priority(p) => write_tlv(out, ATTR_PRIORITY, &p.to_be_bytes()),
        StunAttribute::UseCandidate => write_tlv(out, ATTR_USE_CANDIDATE, &[]),
        StunAttribute::IceControlled(tb) => write_tlv(out, ATTR_ICE_CONTROLLED, &tb.to_be_bytes()),
        StunAttribute::IceControlling(tb) => {
            write_tlv(out, ATTR_ICE_CONTROLLING, &tb.to_be_bytes())
        }
        StunAttribute::MessageIntegrity(tag) => write_tlv(out, ATTR_MESSAGE_INTEGRITY, tag),
        StunAttribute::Fingerprint(fp) => write_tlv(out, ATTR_FINGERPRINT, &fp.to_be_bytes()),
        StunAttribute::Unknown { attr_type, value } => write_tlv(out, *attr_type, value),
    }
}

fn write_tlv(out: &mut Vec<u8>, attr_type: u16, value: &[u8]) -> Result<()> {
    let val_len = u16::try_from(value.len())
        .map_err(|_| RtcError::InvalidStun("STUN attribute value exceeds u16 length".to_owned()))?;
    out.extend_from_slice(&attr_type.to_be_bytes());
    out.extend_from_slice(&val_len.to_be_bytes());
    out.extend_from_slice(value);
    let pad = (4 - (value.len() % 4)) % 4;
    out.extend(std::iter::repeat_n(0u8, pad));
    Ok(())
}
