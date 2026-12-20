//! RFC 4960 SCTP association state machine with authenticated cookies and RFC 8832 DCEP.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

use crate::crypto::{constant_time_eq, hmac_sha1};
use crate::error::{Result, RtcError};
pub use crate::sctp_wire::{
    CHUNK_COOKIE_ACK, CHUNK_COOKIE_ECHO, CHUNK_DATA, CHUNK_HEARTBEAT, CHUNK_HEARTBEAT_ACK,
    CHUNK_INIT, CHUNK_INIT_ACK, CHUNK_SACK, CHUNK_SHUTDOWN, CHUNK_SHUTDOWN_ACK,
    CHUNK_SHUTDOWN_COMPLETE, ChannelType, DCEP_ACK, DCEP_OPEN, DataChannelOpen, DataChunk,
    InitChunk, PPID_BINARY, PPID_DCEP, PPID_STRING, SCTP_HEADER_LEN, SackChunk, SctpChunk,
    SctpPacket,
};

/// Default advertised receive window credit in bytes.
const DEFAULT_RWND: u32 = 131_072;
/// Default negotiated stream limit per direction.
const DEFAULT_STREAMS: u16 = 16;
/// Handshake retransmission timeout for `INIT` / `COOKIE-ECHO`.
const HANDSHAKE_RTO: Duration = Duration::from_millis(200);
/// Maximum handshake retransmission attempts.
const MAX_HANDSHAKE_RETRIES: u8 = 5;
/// Authenticated state cookie size: 12-byte payload + 20-byte HMAC-SHA1 tag.
const COOKIE_LEN: usize = 32;

/// SCTP association lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SctpState {
    /// No active association.
    Closed,
    /// `INIT` sent, awaiting `INIT-ACK`.
    CookieWait,
    /// `COOKIE-ECHO` sent, awaiting `COOKIE-ACK`.
    CookieEchoed,
    /// Association established and ready for DataChannel traffic.
    Established,
}

/// High-level events emitted by [`SctpAssociation`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SctpEvent {
    /// SCTP 4-way handshake completed.
    Established,
    /// A DataChannel was opened (either locally acknowledged or opened by peer).
    ChannelOpen {
        /// SCTP stream ID.
        stream_id: u16,
        /// Channel label.
        label: String,
    },
    /// User message delivered in order on an open DataChannel.
    Message {
        /// SCTP stream ID.
        stream_id: u16,
        /// `true` if the payload originated from `PPID_STRING`.
        is_text: bool,
        /// Delivered payload bytes.
        payload: Vec<u8>,
    },
    /// Association closed cleanly.
    Closed,
}

/// Sans-I/O SCTP + DCEP DataChannel state machine.
#[derive(Debug)]
pub struct SctpAssociation {
    local_port: u16,
    remote_port: u16,
    local_tag: u32,
    remote_tag: u32,
    state: SctpState,
    cookie_secret: [u8; 12],
    max_inbound_streams: u16,
    max_outbound_streams: u16,
    next_tsn: u32,
    peer_cum_tsn: Option<u32>,
    seen_ooo_tsns: HashSet<u32>,
    buffered_bytes: usize,
    next_stream_seq: HashMap<u16, u16>,
    expected_stream_seq: HashMap<u16, u16>,
    reorder_buf: HashMap<u16, BTreeMap<u16, (u32, Vec<u8>)>>,
    pending_labels: HashMap<u16, String>,
    pending_handshake: Option<(Vec<u8>, Option<Instant>, u8)>,
    outbound: VecDeque<Vec<u8>>,
    events: VecDeque<SctpEvent>,
}

impl SctpAssociation {
    /// Creates a new SCTP association endpoint.
    pub fn new(local_port: u16, remote_port: u16, local_tag: u32, initial_tsn: u32) -> Self {
        let mut cookie_secret = [0u8; 12];
        cookie_secret[0..4].copy_from_slice(&local_tag.to_be_bytes());
        cookie_secret[4..8].copy_from_slice(&initial_tsn.to_be_bytes());
        cookie_secret[8..10].copy_from_slice(&local_port.to_be_bytes());
        cookie_secret[10..12].copy_from_slice(&remote_port.to_be_bytes());
        Self {
            local_port,
            remote_port,
            local_tag,
            remote_tag: 0,
            state: SctpState::Closed,
            cookie_secret,
            max_inbound_streams: DEFAULT_STREAMS,
            max_outbound_streams: DEFAULT_STREAMS,
            next_tsn: initial_tsn,
            peer_cum_tsn: None,
            seen_ooo_tsns: HashSet::new(),
            buffered_bytes: 0,
            next_stream_seq: HashMap::new(),
            expected_stream_seq: HashMap::new(),
            reorder_buf: HashMap::new(),
            pending_labels: HashMap::new(),
            pending_handshake: None,
            outbound: VecDeque::new(),
            events: VecDeque::new(),
        }
    }

    /// Returns the current association state.
    pub fn state(&self) -> SctpState {
        self.state
    }

    /// Returns the next instant when [`SctpAssociation::handle_timeout`] must run.
    pub fn poll_timeout(&self) -> Option<Instant> {
        self.pending_handshake.as_ref().and_then(|(_, due, _)| *due)
    }

    /// Retransmits pending `INIT` or `COOKIE-ECHO` packets up to the retry cap.
    pub fn handle_timeout(&mut self, now: Instant) {
        let Some((pkt, due, retries)) = self.pending_handshake.take() else {
            return;
        };
        let next_due = due.unwrap_or(now + HANDSHAKE_RTO);
        if now >= next_due {
            if retries == 0 {
                self.state = SctpState::Closed;
                self.events.push_back(SctpEvent::Closed);
                return;
            }
            self.outbound.push_back(pkt.clone());
            self.pending_handshake = Some((pkt, Some(now + HANDSHAKE_RTO), retries - 1));
        } else {
            self.pending_handshake = Some((pkt, Some(next_due), retries));
        }
    }

    /// Pops the next encoded SCTP packet to transmit.
    pub fn poll_transmit(&mut self) -> Option<Vec<u8>> {
        self.outbound.pop_front()
    }

    /// Pops the next high-level SCTP/DataChannel event.
    pub fn poll_event(&mut self) -> Option<SctpEvent> {
        self.events.pop_front()
    }

    /// Initiates the SCTP 4-way handshake by sending `INIT`.
    pub fn connect(&mut self) {
        let init = SctpChunk::Init(InitChunk {
            initiate_tag: self.local_tag,
            a_rwnd: DEFAULT_RWND,
            outbound_streams: DEFAULT_STREAMS,
            inbound_streams: DEFAULT_STREAMS,
            initial_tsn: self.next_tsn,
            params: Vec::new(),
        });
        if let Ok(encoded) = self.encode_packet(0, vec![init]) {
            self.outbound.push_back(encoded.clone());
            self.pending_handshake = Some((encoded, None, MAX_HANDSHAKE_RETRIES));
            self.state = SctpState::CookieWait;
        }
    }

    /// Opens a reliable, ordered DataChannel on `stream_id` via DCEP `DATA_CHANNEL_OPEN`.
    pub fn open_channel(&mut self, stream_id: u16, label: impl Into<String>) -> Result<()> {
        if self.state != SctpState::Established {
            return Err(RtcError::InvalidState(
                "SCTP association not established".to_owned(),
            ));
        }
        if stream_id >= self.max_outbound_streams {
            return Err(RtcError::InvalidSctp(format!(
                "stream id {stream_id} exceeds negotiated outbound limit {}",
                self.max_outbound_streams
            )));
        }
        let label = label.into();
        let open = DataChannelOpen {
            channel_type: ChannelType::Reliable,
            priority: 0,
            reliability_param: 0,
            label: label.clone(),
            protocol: String::new(),
        };
        let encoded = open.encode()?;
        self.pending_labels.insert(stream_id, label);
        self.queue_data(stream_id, PPID_DCEP, encoded)
    }

    /// Sends a UTF-8 string or binary message on an established DataChannel stream.
    pub fn send_message(&mut self, stream_id: u16, is_text: bool, payload: Vec<u8>) -> Result<()> {
        if self.state != SctpState::Established {
            return Err(RtcError::InvalidState(
                "SCTP association not established".to_owned(),
            ));
        }
        if stream_id >= self.max_outbound_streams {
            return Err(RtcError::InvalidSctp(format!(
                "stream id {stream_id} exceeds negotiated outbound limit {}",
                self.max_outbound_streams
            )));
        }
        let ppid = if is_text { PPID_STRING } else { PPID_BINARY };
        self.queue_data(stream_id, ppid, payload)
    }

    /// Sends a graceful `SHUTDOWN` chunk.
    pub fn close(&mut self) {
        if self.state == SctpState::Established {
            let cum_tsn = self.peer_cum_tsn.unwrap_or(0);
            let _ = self.send_chunks(self.remote_tag, vec![SctpChunk::Shutdown(cum_tsn)]);
            self.pending_handshake = None;
            self.state = SctpState::Closed;
        }
    }

    /// Processes an incoming raw SCTP packet.
    pub fn handle_packet(&mut self, raw: &[u8]) -> Result<()> {
        let pkt = SctpPacket::decode(raw)?;
        let is_init = pkt.chunks.iter().any(|c| matches!(c, SctpChunk::Init(_)));
        let valid_tag = if is_init {
            pkt.verification_tag == 0
        } else {
            pkt.verification_tag == self.local_tag
        };
        if !valid_tag {
            return Err(RtcError::InvalidSctp(format!(
                "verification tag mismatch: got {:#x}, expected {:#x}",
                pkt.verification_tag,
                if is_init { 0 } else { self.local_tag }
            )));
        }
        for chunk in pkt.chunks {
            self.handle_chunk(chunk)?;
        }
        Ok(())
    }

    fn handle_chunk(&mut self, chunk: SctpChunk) -> Result<()> {
        match chunk {
            SctpChunk::Init(init) => {
                let out_streams = init.inbound_streams.min(DEFAULT_STREAMS);
                let in_streams = init.outbound_streams.min(DEFAULT_STREAMS);
                let cookie = self.build_cookie(&init, in_streams, out_streams);
                let ack = SctpChunk::InitAck(InitChunk {
                    initiate_tag: self.local_tag,
                    a_rwnd: DEFAULT_RWND,
                    outbound_streams: out_streams,
                    inbound_streams: in_streams,
                    initial_tsn: self.next_tsn,
                    params: cookie,
                });
                self.send_chunks(init.initiate_tag, vec![ack])?;
            }
            SctpChunk::InitAck(ack) => {
                if self.state == SctpState::CookieWait {
                    self.remote_tag = ack.initiate_tag;
                    self.peer_cum_tsn = Some(ack.initial_tsn.wrapping_sub(1));
                    self.max_outbound_streams = ack.inbound_streams.min(DEFAULT_STREAMS);
                    self.max_inbound_streams = ack.outbound_streams.min(DEFAULT_STREAMS);
                    let encoded = self
                        .encode_packet(self.remote_tag, vec![SctpChunk::CookieEcho(ack.params)])?;
                    self.outbound.push_back(encoded.clone());
                    self.pending_handshake = Some((encoded, None, MAX_HANDSHAKE_RETRIES));
                    self.state = SctpState::CookieEchoed;
                }
            }
            SctpChunk::CookieEcho(cookie) => {
                let (remote_tag, init_tsn, in_streams, out_streams) =
                    self.verify_cookie(&cookie)?;
                if self.state == SctpState::Closed || self.state == SctpState::CookieWait {
                    self.remote_tag = remote_tag;
                    self.peer_cum_tsn = Some(init_tsn.wrapping_sub(1));
                    self.max_inbound_streams = in_streams;
                    self.max_outbound_streams = out_streams;
                    self.pending_handshake = None;
                    self.state = SctpState::Established;
                    self.events.push_back(SctpEvent::Established);
                }
                self.send_chunks(self.remote_tag, vec![SctpChunk::CookieAck])?;
            }
            SctpChunk::CookieAck => {
                if self.state == SctpState::CookieEchoed {
                    self.pending_handshake = None;
                    self.state = SctpState::Established;
                    self.events.push_back(SctpEvent::Established);
                }
            }
            SctpChunk::Heartbeat(info) => {
                if self.state == SctpState::Established {
                    self.send_chunks(self.remote_tag, vec![SctpChunk::HeartbeatAck(info)])?;
                }
            }
            SctpChunk::Shutdown(_) => {
                if self.state == SctpState::Established {
                    self.send_chunks(self.remote_tag, vec![SctpChunk::ShutdownAck])?;
                    self.state = SctpState::Closed;
                    self.events.push_back(SctpEvent::Closed);
                }
            }
            SctpChunk::ShutdownAck => {
                self.send_chunks(self.remote_tag, vec![SctpChunk::ShutdownComplete])?;
                self.state = SctpState::Closed;
                self.events.push_back(SctpEvent::Closed);
            }
            SctpChunk::ShutdownComplete => {
                self.state = SctpState::Closed;
                self.events.push_back(SctpEvent::Closed);
            }
            SctpChunk::Data(data) => self.handle_data(data)?,
            SctpChunk::Sack(_) | SctpChunk::HeartbeatAck(_) => {}
        }
        Ok(())
    }

    fn handle_data(&mut self, data: DataChunk) -> Result<()> {
        if self.state != SctpState::Established {
            return Err(RtcError::InvalidState(
                "DATA chunk received before SCTP established".to_owned(),
            ));
        }
        if data.flags != 0x03 {
            return Err(RtcError::InvalidSctp(format!(
                "fragmented DATA chunks not supported (flags={:#x})",
                data.flags
            )));
        }
        if data.stream_id >= self.max_inbound_streams {
            return Err(RtcError::InvalidSctp(format!(
                "stream id {} exceeds negotiated inbound limit {}",
                data.stream_id, self.max_inbound_streams
            )));
        }
        if let Some(cum) = self.peer_cum_tsn {
            let diff = data.tsn.wrapping_sub(cum) as i32;
            if diff <= 0 || self.seen_ooo_tsns.contains(&data.tsn) {
                self.send_chunks(
                    self.remote_tag,
                    vec![SctpChunk::Sack(SackChunk {
                        cum_tsn_ack: cum,
                        a_rwnd: DEFAULT_RWND.saturating_sub(self.buffered_bytes as u32),
                    })],
                )?;
                return Ok(());
            }
        }
        if self.buffered_bytes.saturating_add(data.payload.len()) > DEFAULT_RWND as usize {
            return Err(RtcError::InvalidSctp("receive window exceeded".to_owned()));
        }

        let new_cum = match self.peer_cum_tsn {
            None => data.tsn,
            Some(prev) if data.tsn == prev.wrapping_add(1) => {
                let mut cur = data.tsn;
                while self.seen_ooo_tsns.remove(&cur.wrapping_add(1)) {
                    cur = cur.wrapping_add(1);
                }
                cur
            }
            Some(prev) => {
                self.seen_ooo_tsns.insert(data.tsn);
                prev
            }
        };
        self.peer_cum_tsn = Some(new_cum);
        self.buffered_bytes += data.payload.len();

        let mut ready = Vec::new();
        {
            let entry = self.reorder_buf.entry(data.stream_id).or_default();
            entry.insert(data.stream_seq, (data.ppid, data.payload));
            let expected = self.expected_stream_seq.entry(data.stream_id).or_insert(0);
            while let Some(item) = entry.remove(expected) {
                *expected = expected.wrapping_add(1);
                ready.push(item);
            }
        }
        self.send_chunks(
            self.remote_tag,
            vec![SctpChunk::Sack(SackChunk {
                cum_tsn_ack: new_cum,
                a_rwnd: DEFAULT_RWND.saturating_sub(self.buffered_bytes as u32),
            })],
        )?;
        for (ppid, payload) in ready {
            self.buffered_bytes = self.buffered_bytes.saturating_sub(payload.len());
            if ppid == PPID_DCEP {
                self.handle_dcep(data.stream_id, &payload)?;
            } else {
                self.events.push_back(SctpEvent::Message {
                    stream_id: data.stream_id,
                    is_text: ppid == PPID_STRING,
                    payload,
                });
            }
        }
        Ok(())
    }

    fn handle_dcep(&mut self, stream_id: u16, payload: &[u8]) -> Result<()> {
        let msg_type = *payload
            .first()
            .ok_or_else(|| RtcError::InvalidDataChannel("empty DCEP payload".to_owned()))?;
        match msg_type {
            DCEP_OPEN => {
                let open = DataChannelOpen::decode(payload)?;
                self.queue_data(stream_id, PPID_DCEP, vec![DCEP_ACK])?;
                self.events.push_back(SctpEvent::ChannelOpen {
                    stream_id,
                    label: open.label,
                });
            }
            DCEP_ACK => {
                let label = self.pending_labels.remove(&stream_id).unwrap_or_default();
                self.events
                    .push_back(SctpEvent::ChannelOpen { stream_id, label });
            }
            other => {
                return Err(RtcError::InvalidDataChannel(format!(
                    "unknown DCEP message type: {other:#x}"
                )));
            }
        }
        Ok(())
    }

    fn build_cookie(&self, init: &InitChunk, in_streams: u16, out_streams: u16) -> Vec<u8> {
        let mut body = [0u8; 12];
        body[0..4].copy_from_slice(&init.initiate_tag.to_be_bytes());
        body[4..8].copy_from_slice(&init.initial_tsn.to_be_bytes());
        body[8..10].copy_from_slice(&in_streams.to_be_bytes());
        body[10..12].copy_from_slice(&out_streams.to_be_bytes());
        let mac = hmac_sha1(&self.cookie_secret, &body);
        let mut cookie = Vec::with_capacity(COOKIE_LEN);
        cookie.extend_from_slice(&body);
        cookie.extend_from_slice(&mac);
        cookie
    }

    fn verify_cookie(&self, cookie: &[u8]) -> Result<(u32, u32, u16, u16)> {
        if cookie.len() != COOKIE_LEN {
            return Err(RtcError::InvalidSctp(
                "invalid state cookie length".to_owned(),
            ));
        }
        let expected = hmac_sha1(&self.cookie_secret, &cookie[..12]);
        if !constant_time_eq(&expected, &cookie[12..]) {
            return Err(RtcError::InvalidSctp(
                "invalid state cookie HMAC".to_owned(),
            ));
        }
        let remote_tag = u32::from_be_bytes([cookie[0], cookie[1], cookie[2], cookie[3]]);
        let init_tsn = u32::from_be_bytes([cookie[4], cookie[5], cookie[6], cookie[7]]);
        let in_streams = u16::from_be_bytes([cookie[8], cookie[9]]);
        let out_streams = u16::from_be_bytes([cookie[10], cookie[11]]);
        Ok((remote_tag, init_tsn, in_streams, out_streams))
    }

    fn queue_data(&mut self, stream_id: u16, ppid: u32, payload: Vec<u8>) -> Result<()> {
        let tsn = self.next_tsn;
        self.next_tsn = self.next_tsn.wrapping_add(1);
        let seq_slot = self.next_stream_seq.entry(stream_id).or_insert(0);
        let stream_seq = *seq_slot;
        *seq_slot = seq_slot.wrapping_add(1);

        let chunk = SctpChunk::Data(DataChunk {
            flags: 0x03, // B=1, E=1 (complete unfragmented message)
            tsn,
            stream_id,
            stream_seq,
            ppid,
            payload,
        });
        self.send_chunks(self.remote_tag, vec![chunk])
    }

    fn encode_packet(&self, verification_tag: u32, chunks: Vec<SctpChunk>) -> Result<Vec<u8>> {
        let pkt = SctpPacket {
            src_port: self.local_port,
            dst_port: self.remote_port,
            verification_tag,
            chunks,
        };
        pkt.encode()
    }

    fn send_chunks(&mut self, verification_tag: u32, chunks: Vec<SctpChunk>) -> Result<()> {
        let encoded = self.encode_packet(verification_tag, chunks)?;
        self.outbound.push_back(encoded);
        Ok(())
    }
}
