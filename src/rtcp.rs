//! RFC 3550 / RFC 4585 / TWCC RTCP packet encoders and decoders.

use crate::error::{Result, RtcError};

/// RTCP Sender Report payload type.
pub const PT_SR: u8 = 200;
/// RTCP Receiver Report payload type.
pub const PT_RR: u8 = 201;
/// RTCP Transport-layer Feedback payload type (NACK, TWCC).
pub const PT_RTPFB: u8 = 205;
/// RTCP Payload-specific Feedback payload type (PLI, FIR).
pub const PT_PSFB: u8 = 206;

const FMT_NACK: u8 = 1;
const FMT_TWCC: u8 = 15;
const FMT_PLI: u8 = 1;
const FMT_FIR: u8 = 4;

/// A single RTCP reception report block (24 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceptionReport {
    /// SSRC of the media source being reported.
    pub ssrc: u32,
    /// Fraction lost (0..=255, representing `fraction / 256`).
    pub fraction_lost: u8,
    /// Cumulative number of packets lost (24-bit unsigned).
    pub cumulative_lost: u32,
    /// Extended highest sequence number received.
    pub highest_seq: u32,
    /// Interarrival jitter estimate.
    pub jitter: u32,
    /// Middle 32 bits of last SR NTP timestamp.
    pub last_sr: u32,
    /// Delay since last SR in `1/65536` second units.
    pub delay_since_last_sr: u32,
}

impl ReceptionReport {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.ssrc.to_be_bytes());
        let lost_bytes = self.cumulative_lost.to_be_bytes();
        out.push(self.fraction_lost);
        out.extend_from_slice(&lost_bytes[1..4]);
        out.extend_from_slice(&self.highest_seq.to_be_bytes());
        out.extend_from_slice(&self.jitter.to_be_bytes());
        out.extend_from_slice(&self.last_sr.to_be_bytes());
        out.extend_from_slice(&self.delay_since_last_sr.to_be_bytes());
    }

    fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < 24 {
            return Err(RtcError::short("RTCP reception report", 24, buf.len()));
        }
        Ok(Self {
            ssrc: u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]),
            fraction_lost: buf[4],
            cumulative_lost: u32::from_be_bytes([0, buf[5], buf[6], buf[7]]),
            highest_seq: u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]),
            jitter: u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]),
            last_sr: u32::from_be_bytes([buf[16], buf[17], buf[18], buf[19]]),
            delay_since_last_sr: u32::from_be_bytes([buf[20], buf[21], buf[22], buf[23]]),
        })
    }
}

/// RTCP Sender Report (PT=200).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SenderReport {
    /// Sender SSRC.
    pub ssrc: u32,
    /// NTP timestamp (64-bit).
    pub ntp_time: u64,
    /// RTP timestamp matching `ntp_time`.
    pub rtp_time: u32,
    /// Total packets sent.
    pub packet_count: u32,
    /// Total payload octets sent.
    pub octet_count: u32,
    /// Attached reception report blocks.
    pub reports: Vec<ReceptionReport>,
}

/// RTCP Receiver Report (PT=201).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiverReport {
    /// Receiver SSRC.
    pub ssrc: u32,
    /// Attached reception report blocks.
    pub reports: Vec<ReceptionReport>,
}

/// RTCP Generic NACK feedback (PT=205, FMT=1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nack {
    /// SSRC of packet sender.
    pub sender_ssrc: u32,
    /// SSRC of media source experiencing loss.
    pub media_ssrc: u32,
    /// Lost RTP sequence numbers.
    pub lost_seqs: Vec<u16>,
}

/// RTCP Picture Loss Indication (PT=206, FMT=1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pli {
    /// SSRC of packet sender.
    pub sender_ssrc: u32,
    /// SSRC of media source.
    pub media_ssrc: u32,
}

/// RTCP Full Intra Request (PT=206, FMT=4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fir {
    /// SSRC of packet sender.
    pub sender_ssrc: u32,
    /// SSRC of media source.
    pub media_ssrc: u32,
    /// Command sequence number.
    pub sequence_number: u8,
}

/// Per-packet receive delta entry for TWCC feedback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TwccPacketStatus {
    /// Transport-wide sequence number.
    pub seq: u16,
    /// `Some(delta_us)` if received, `None` if lost.
    pub receive_delta_us: Option<i64>,
}

/// RTCP Transport-Wide Congestion Control feedback (PT=205, FMT=15).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TwccFeedback {
    /// SSRC of packet sender.
    pub sender_ssrc: u32,
    /// SSRC of media source.
    pub media_ssrc: u32,
    /// Base transport-wide sequence number.
    pub base_seq: u16,
    /// Reference time in 64ms units (24-bit signed on wire).
    pub reference_time_64ms: u32,
    /// Feedback packet sequence counter.
    pub fb_pkt_count: u8,
    /// Per-packet arrival deltas relative to the previous received packet.
    pub packets: Vec<TwccPacketStatus>,
}

/// Decoded RTCP packet variants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RtcpPacket {
    /// Sender Report.
    SenderReport(SenderReport),
    /// Receiver Report.
    ReceiverReport(ReceiverReport),
    /// Generic NACK.
    Nack(Nack),
    /// Picture Loss Indication.
    Pli(Pli),
    /// Full Intra Request.
    Fir(Fir),
    /// Transport-Wide Congestion Control feedback.
    TwccFeedback(TwccFeedback),
}

impl RtcpPacket {
    /// Encodes this RTCP packet into wire bytes.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut body = Vec::new();
        let (pt, fmt) = match self {
            Self::SenderReport(sr) => {
                if sr.reports.len() > 31 {
                    return Err(RtcError::InvalidRtcp(
                        "SR report block count exceeds 31".to_owned(),
                    ));
                }
                body.extend_from_slice(&sr.ssrc.to_be_bytes());
                body.extend_from_slice(&sr.ntp_time.to_be_bytes());
                body.extend_from_slice(&sr.rtp_time.to_be_bytes());
                body.extend_from_slice(&sr.packet_count.to_be_bytes());
                body.extend_from_slice(&sr.octet_count.to_be_bytes());
                for r in &sr.reports {
                    r.encode(&mut body);
                }
                (PT_SR, u8::try_from(sr.reports.len()).unwrap_or(0))
            }
            Self::ReceiverReport(rr) => {
                if rr.reports.len() > 31 {
                    return Err(RtcError::InvalidRtcp(
                        "RR report block count exceeds 31".to_owned(),
                    ));
                }
                body.extend_from_slice(&rr.ssrc.to_be_bytes());
                for r in &rr.reports {
                    r.encode(&mut body);
                }
                (PT_RR, u8::try_from(rr.reports.len()).unwrap_or(0))
            }
            Self::Nack(nack) => {
                body.extend_from_slice(&nack.sender_ssrc.to_be_bytes());
                body.extend_from_slice(&nack.media_ssrc.to_be_bytes());
                encode_nack_fci(&nack.lost_seqs, &mut body);
                (PT_RTPFB, FMT_NACK)
            }
            Self::Pli(pli) => {
                body.extend_from_slice(&pli.sender_ssrc.to_be_bytes());
                body.extend_from_slice(&pli.media_ssrc.to_be_bytes());
                (PT_PSFB, FMT_PLI)
            }
            Self::Fir(fir) => {
                body.extend_from_slice(&fir.sender_ssrc.to_be_bytes());
                body.extend_from_slice(&fir.media_ssrc.to_be_bytes());
                body.extend_from_slice(&fir.media_ssrc.to_be_bytes());
                body.extend_from_slice(&[fir.sequence_number, 0, 0, 0]);
                (PT_PSFB, FMT_FIR)
            }
            Self::TwccFeedback(twcc) => {
                body.extend_from_slice(&twcc.sender_ssrc.to_be_bytes());
                body.extend_from_slice(&twcc.media_ssrc.to_be_bytes());
                encode_twcc_fci(twcc, &mut body)?;
                (PT_RTPFB, FMT_TWCC)
            }
        };

        while (body.len() % 4) != 0 {
            body.push(0);
        }
        let words_minus_one = u16::try_from(body.len() / 4)
            .map_err(|_| RtcError::InvalidRtcp("RTCP packet exceeds u16 word count".to_owned()))?;
        let mut out = Vec::with_capacity(4 + body.len());
        out.push(0x80 | (fmt & 0x1F));
        out.push(pt);
        out.extend_from_slice(&words_minus_one.to_be_bytes());
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// Decodes a single RTCP packet from raw wire bytes.
    pub fn decode(data: &[u8]) -> Result<Self> {
        if data.len() < 4 {
            return Err(RtcError::short("RTCP header", 4, data.len()));
        }
        if (data[0] >> 6) != 2 {
            return Err(RtcError::InvalidRtcp("unsupported RTCP version".to_owned()));
        }
        let fmt = data[0] & 0x1F;
        let pt = data[1];
        let total_len = (usize::from(u16::from_be_bytes([data[2], data[3]])) + 1) * 4;
        if data.len() < total_len {
            return Err(RtcError::short("RTCP packet", total_len, data.len()));
        }
        let body = &data[4..total_len];

        match pt {
            PT_SR => decode_sr(fmt, body),
            PT_RR => decode_rr(fmt, body),
            PT_RTPFB if fmt == FMT_NACK => decode_nack(body),
            PT_RTPFB if fmt == FMT_TWCC => decode_twcc(body),
            PT_PSFB if fmt == FMT_PLI => decode_pli(body),
            PT_PSFB if fmt == FMT_FIR => decode_fir(body),
            _ => Err(RtcError::InvalidRtcp(format!(
                "unsupported RTCP pt={pt} fmt={fmt}"
            ))),
        }
    }
}

fn decode_sr(count: u8, body: &[u8]) -> Result<RtcpPacket> {
    if body.len() < 24 {
        return Err(RtcError::short("RTCP SR", 24, body.len()));
    }
    let ssrc = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
    let ntp_time = u64::from_be_bytes([
        body[4], body[5], body[6], body[7], body[8], body[9], body[10], body[11],
    ]);
    let rtp_time = u32::from_be_bytes([body[12], body[13], body[14], body[15]]);
    let packet_count = u32::from_be_bytes([body[16], body[17], body[18], body[19]]);
    let octet_count = u32::from_be_bytes([body[20], body[21], body[22], body[23]]);
    let reports = decode_reports(count, &body[24..])?;
    Ok(RtcpPacket::SenderReport(SenderReport {
        ssrc,
        ntp_time,
        rtp_time,
        packet_count,
        octet_count,
        reports,
    }))
}

fn decode_rr(count: u8, body: &[u8]) -> Result<RtcpPacket> {
    if body.len() < 4 {
        return Err(RtcError::short("RTCP RR", 4, body.len()));
    }
    let ssrc = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
    let reports = decode_reports(count, &body[4..])?;
    Ok(RtcpPacket::ReceiverReport(ReceiverReport { ssrc, reports }))
}

fn decode_reports(count: u8, buf: &[u8]) -> Result<Vec<ReceptionReport>> {
    let mut reports = Vec::with_capacity(usize::from(count));
    for i in 0..usize::from(count) {
        let start = i * 24;
        reports.push(ReceptionReport::decode(
            buf.get(start..start + 24)
                .ok_or_else(|| RtcError::short("RTCP report block", start + 24, buf.len()))?,
        )?);
    }
    Ok(reports)
}

fn encode_nack_fci(seqs: &[u16], out: &mut Vec<u8>) {
    if seqs.is_empty() {
        return;
    }
    let mut sorted = seqs.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let mut i = 0;
    while i < sorted.len() {
        let pid = sorted[i];
        let mut blp = 0u16;
        i += 1;
        while i < sorted.len() {
            let delta = sorted[i].wrapping_sub(pid);
            if (1..=16).contains(&delta) {
                blp |= 1u16 << (delta - 1);
                i += 1;
            } else {
                break;
            }
        }
        out.extend_from_slice(&pid.to_be_bytes());
        out.extend_from_slice(&blp.to_be_bytes());
    }
}

fn decode_nack(body: &[u8]) -> Result<RtcpPacket> {
    if body.len() < 8 {
        return Err(RtcError::short("RTCP NACK", 8, body.len()));
    }
    let sender_ssrc = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
    let media_ssrc = u32::from_be_bytes([body[4], body[5], body[6], body[7]]);
    let mut lost_seqs = Vec::new();
    for chunk in body[8..].as_chunks::<4>().0 {
        let pid = u16::from_be_bytes([chunk[0], chunk[1]]);
        let blp = u16::from_be_bytes([chunk[2], chunk[3]]);
        lost_seqs.push(pid);
        for bit in 0..16 {
            if (blp & (1u16 << bit)) != 0 {
                lost_seqs.push(pid.wrapping_add(bit + 1));
            }
        }
    }
    Ok(RtcpPacket::Nack(Nack {
        sender_ssrc,
        media_ssrc,
        lost_seqs,
    }))
}

fn decode_pli(body: &[u8]) -> Result<RtcpPacket> {
    if body.len() < 8 {
        return Err(RtcError::short("RTCP PLI", 8, body.len()));
    }
    Ok(RtcpPacket::Pli(Pli {
        sender_ssrc: u32::from_be_bytes([body[0], body[1], body[2], body[3]]),
        media_ssrc: u32::from_be_bytes([body[4], body[5], body[6], body[7]]),
    }))
}

fn decode_fir(body: &[u8]) -> Result<RtcpPacket> {
    if body.len() < 16 {
        return Err(RtcError::short("RTCP FIR", 16, body.len()));
    }
    Ok(RtcpPacket::Fir(Fir {
        sender_ssrc: u32::from_be_bytes([body[0], body[1], body[2], body[3]]),
        media_ssrc: u32::from_be_bytes([body[4], body[5], body[6], body[7]]),
        sequence_number: body[12],
    }))
}

fn encode_twcc_fci(twcc: &TwccFeedback, out: &mut Vec<u8>) -> Result<()> {
    let count = u16::try_from(twcc.packets.len())
        .map_err(|_| RtcError::InvalidRtcp("TWCC packet count exceeds u16".to_owned()))?;
    out.extend_from_slice(&twcc.base_seq.to_be_bytes());
    out.extend_from_slice(&count.to_be_bytes());
    let ref_bytes = twcc.reference_time_64ms.to_be_bytes();
    out.extend_from_slice(&ref_bytes[1..4]);
    out.push(twcc.fb_pkt_count);

    // Emit one 2-bit status chunk per group of 7 packets (status vector chunk: 1|1|7*2b).
    let mut deltas = Vec::new();
    for group in twcc.packets.chunks(7) {
        let mut chunk = 0xC000u16; // T=1 (status vector), S=1 (2-bit symbols)
        for (i, pkt) in group.iter().enumerate() {
            let symbol = match pkt.receive_delta_us {
                None => 0u16,
                Some(us) => {
                    let units = (us / 250).clamp(i64::from(i16::MIN), i64::from(i16::MAX)) as i16;
                    deltas.push(units);
                    2u16 // large/signed 2-byte delta
                }
            };
            chunk |= symbol << (12 - i * 2);
        }
        out.extend_from_slice(&chunk.to_be_bytes());
    }
    for d in deltas {
        out.extend_from_slice(&d.to_be_bytes());
    }
    Ok(())
}

fn decode_twcc(body: &[u8]) -> Result<RtcpPacket> {
    if body.len() < 16 {
        return Err(RtcError::short("RTCP TWCC", 16, body.len()));
    }
    let sender_ssrc = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
    let media_ssrc = u32::from_be_bytes([body[4], body[5], body[6], body[7]]);
    let base_seq = u16::from_be_bytes([body[8], body[9]]);
    let packet_count = usize::from(u16::from_be_bytes([body[10], body[11]]));
    let reference_time_64ms = u32::from_be_bytes([0, body[12], body[13], body[14]]);
    let fb_pkt_count = body[15];

    let mut offset = 16;
    let mut symbols = Vec::with_capacity(packet_count);
    while symbols.len() < packet_count {
        if offset + 2 > body.len() {
            return Err(RtcError::InvalidRtcp(
                "truncated TWCC status chunk".to_owned(),
            ));
        }
        let chunk = u16::from_be_bytes([body[offset], body[offset + 1]]);
        offset += 2;
        if (chunk & 0x8000) == 0 {
            // T=0: run-length chunk (0 | 2-bit symbol | 13-bit run length).
            let sym = (chunk >> 13) & 0x03;
            let run_len = usize::from(chunk & 0x1FFF);
            let take = run_len.min(packet_count - symbols.len());
            symbols.extend(std::iter::repeat_n(sym, take));
        } else if (chunk & 0xC000) == 0x8000 {
            // T=1, S=0: 1-bit status vector chunk (1 | 0 | 14*1b).
            for i in 0..14 {
                if symbols.len() >= packet_count {
                    break;
                }
                symbols.push((chunk >> (13 - i)) & 0x01);
            }
        } else {
            // T=1, S=1: 2-bit status vector chunk (1 | 1 | 7*2b).
            for i in 0..7 {
                if symbols.len() >= packet_count {
                    break;
                }
                symbols.push((chunk >> (12 - i * 2)) & 0x03);
            }
        }
    }

    let mut packets = Vec::with_capacity(packet_count);
    for (idx, sym) in symbols.into_iter().enumerate() {
        let seq = base_seq.wrapping_add(idx as u16);
        let receive_delta_us = match sym {
            0 => None,
            1 => {
                if offset >= body.len() {
                    return Err(RtcError::InvalidRtcp(
                        "truncated TWCC 1-byte delta".to_owned(),
                    ));
                }
                let units = i64::from(body[offset]);
                offset += 1;
                Some(units * 250)
            }
            _ => {
                if offset + 2 > body.len() {
                    return Err(RtcError::InvalidRtcp(
                        "truncated TWCC 2-byte delta".to_owned(),
                    ));
                }
                let units = i64::from(i16::from_be_bytes([body[offset], body[offset + 1]]));
                offset += 2;
                Some(units * 250)
            }
        };
        packets.push(TwccPacketStatus {
            seq,
            receive_delta_us,
        });
    }

    Ok(RtcpPacket::TwccFeedback(TwccFeedback {
        sender_ssrc,
        media_ssrc,
        base_seq,
        reference_time_64ms,
        fb_pkt_count,
        packets,
    }))
}
