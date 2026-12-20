//! Sans-I/O WebRTC session state machine (`RtcSession`).
//!
//! Coordinates SDP negotiation, ICE connectivity checks and nomination,
//! SRTP/SRTCP media protection, SCTP/DCEP DataChannels, and congestion control
//! without depending on any async runtime or OS socket API.
//!
//! **v0.1 transport security scope:** DTLS handshake and transport encryption
//! for SCTP are delegated to the caller. Sessions use pre-shared SRTP master
//! keys and salts supplied in [`SessionConfig`].

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::time::Instant;

use crate::congestion::{BandwidthEstimate, BandwidthEstimator};
use crate::error::{Result, RtcError};
use crate::ice::{IceAgent, IceEvent, IceRole};
use crate::rtcp::RtcpPacket;
use crate::rtp::RtpPacket;
use crate::sctp::{SctpAssociation, SctpEvent, SctpState};
use crate::sdp::{IceCandidate, SessionDescription};
use crate::srtp::{SRTP_MASTER_KEY_LEN, SRTP_MASTER_SALT_LEN, SrtpContext};
use crate::stun::StunMessage;

/// DTLS application-data content type used for RFC 7983 demultiplexing of SCTP packets.
const DTLS_APP_DATA_BYTE: u8 = 23;

/// Media track kind for encoded packet exchange with `vidr` / `voxr`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaTrackKind {
    /// Audio track (for example Opus from `voxr`).
    Audio,
    /// Video track (for example H.264/VP8/AV1 from `vidr`).
    Video,
}

/// Explicit buffer-ownership route for zero-copy integration with `vidr` / `voxr`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketRoute {
    /// Caller supplied or consumed a borrowed slice without extra frame copying.
    ZeroCopySlice,
    /// Payload was copied into an owned packet buffer.
    CopiedBuffer,
}

/// Encoded media frame or packet exchanged through [`RtcSession`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedMediaPacket {
    /// Audio or video track kind.
    pub kind: MediaTrackKind,
    /// RTP payload type.
    pub payload_type: u8,
    /// RTP sequence number.
    pub sequence_number: u16,
    /// RTP media timestamp.
    pub timestamp: u32,
    /// Track SSRC identifier.
    pub ssrc: u32,
    /// Buffer ownership accounting for `vidr` / `voxr`.
    pub route: PacketRoute,
    /// Encoded codec payload bytes.
    pub payload: Vec<u8>,
}

/// Incoming network datagram fed to [`RtcSession::handle_input`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncomingPacket {
    /// Local socket address that received the datagram.
    pub local: SocketAddr,
    /// Remote peer socket address that sent the datagram.
    pub remote: SocketAddr,
    /// Raw datagram bytes.
    pub payload: Vec<u8>,
}

/// High-level state of an [`RtcSession`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    /// Session created, awaiting remote SDP and ICE checks.
    New,
    /// ICE connectivity checks in progress.
    Connecting,
    /// ICE pair nominated and SCTP/SRTP channels ready.
    Connected,
    /// Session closed.
    Closed,
}

/// Outgoing item produced by [`RtcSession::poll_output`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RtcOutput {
    /// Raw UDP datagram to transmit on the host socket.
    Transmit {
        /// Local source socket address.
        local: SocketAddr,
        /// Remote destination socket address.
        remote: SocketAddr,
        /// Wire bytes to send.
        payload: Vec<u8>,
    },
    /// Session lifecycle state transition.
    StateChanged(SessionState),
    /// A DataChannel opened and is ready for messages.
    DataChannelOpen {
        /// SCTP stream ID.
        stream_id: u16,
        /// Channel label.
        label: String,
    },
    /// A DataChannel message arrived in order.
    DataChannelMessage {
        /// SCTP stream ID.
        stream_id: u16,
        /// `true` if UTF-8 text (`PPID_STRING`), `false` if binary.
        is_text: bool,
        /// Message payload bytes.
        payload: Vec<u8>,
    },
    /// A decrypted RTP media packet arrived.
    MediaPacket(EncodedMediaPacket),
    /// A decrypted RTCP feedback packet arrived.
    RtcpPacket(RtcpPacket),
    /// Consent freshness expired on the active ICE pair.
    ConsentExpired,
}

/// Configuration used to construct an [`RtcSession`].
#[derive(Debug, Clone)]
pub struct SessionConfig {
    /// ICE role (controlling for offerer, controlled for answerer).
    pub role: IceRole,
    /// Local ICE username fragment.
    pub ice_ufrag: String,
    /// Local ICE password.
    pub ice_pwd: String,
    /// Random tie-breaker for ICE role conflicts.
    pub tie_breaker: u64,
    /// Local SCTP port (typically `5000`).
    pub sctp_port: u16,
    /// Local SCTP verification tag.
    pub sctp_tag: u32,
    /// Initial SCTP TSN.
    pub sctp_initial_tsn: u32,
    /// SRTP master key for outbound protection (and inbound default if symmetric).
    pub srtp_local_key: [u8; SRTP_MASTER_KEY_LEN],
    /// SRTP master salt for outbound protection.
    pub srtp_local_salt: [u8; SRTP_MASTER_SALT_LEN],
    /// SRTP master key for inbound decryption.
    pub srtp_remote_key: [u8; SRTP_MASTER_KEY_LEN],
    /// SRTP master salt for inbound decryption.
    pub srtp_remote_salt: [u8; SRTP_MASTER_SALT_LEN],
    /// Payload type used to classify incoming audio RTP packets.
    pub audio_payload_type: u8,
    /// Payload type used to classify incoming video RTP packets.
    pub video_payload_type: u8,
}

/// Full-featured sans-I/O WebRTC session.
#[derive(Debug)]
pub struct RtcSession {
    state: SessionState,
    ice: IceAgent,
    sctp: SctpAssociation,
    srtp_out: SrtpContext,
    srtp_in: SrtpContext,
    bwe: BandwidthEstimator,
    audio_pt: u8,
    video_pt: u8,
    next_twcc_seq: u16,
    outputs: VecDeque<RtcOutput>,
    sctp_started: bool,
}

impl RtcSession {
    /// Creates a new sans-I/O WebRTC session from `config`.
    pub fn new(config: SessionConfig) -> Self {
        Self {
            state: SessionState::New,
            ice: IceAgent::new(
                config.role,
                config.ice_ufrag,
                config.ice_pwd,
                config.tie_breaker,
            ),
            sctp: SctpAssociation::new(
                config.sctp_port,
                config.sctp_port,
                config.sctp_tag,
                config.sctp_initial_tsn,
            ),
            srtp_out: SrtpContext::new(config.srtp_local_key, config.srtp_local_salt),
            srtp_in: SrtpContext::new(config.srtp_remote_key, config.srtp_remote_salt),
            bwe: BandwidthEstimator::new(1_000_000, 100_000, 20_000_000),
            audio_pt: config.audio_payload_type,
            video_pt: config.video_payload_type,
            next_twcc_seq: 0,
            outputs: VecDeque::new(),
            sctp_started: false,
        }
    }

    /// Returns the current lifecycle state of the session.
    pub fn state(&self) -> SessionState {
        self.state
    }

    /// Returns the current GCC bandwidth estimate.
    pub fn bandwidth_estimate(&self) -> BandwidthEstimate {
        self.bwe.estimate()
    }

    /// Returns the current SCTP association state.
    pub fn sctp_state(&self) -> SctpState {
        self.sctp.state()
    }

    /// Adds a local ICE candidate to the session.
    pub fn add_local_candidate(&mut self, candidate: IceCandidate) {
        self.ice.add_local_candidate(candidate);
    }

    /// Applies a remote SDP description (ICE credentials and candidates).
    pub fn set_remote_description(&mut self, sdp: &SessionDescription) -> Result<()> {
        let (ufrag, pwd) = sdp
            .ice_credentials()
            .ok_or_else(|| RtcError::InvalidSdp("remote SDP missing ICE credentials".to_owned()))?;
        self.ice.set_remote_credentials(ufrag, pwd);
        for cand in sdp.all_candidates() {
            self.ice.add_remote_candidate(cand.clone());
        }
        Ok(())
    }

    /// Starts ICE connectivity checks at `now`.
    pub fn start(&mut self, now: Instant) {
        if self.state == SessionState::New {
            self.set_state(SessionState::Connecting);
        }
        self.ice.start(now);
        self.drain_ice();
    }

    /// Returns the next instant when [`RtcSession::handle_timeout`] must be called.
    pub fn poll_timeout(&self) -> Option<Instant> {
        match (self.ice.poll_timeout(), self.sctp.poll_timeout()) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    /// Advances session timers at `now`.
    pub fn handle_timeout(&mut self, now: Instant) {
        self.ice.handle_timeout(now);
        self.sctp.handle_timeout(now);
        self.drain_ice();
    }

    /// Pops the next queued output packet or event.
    pub fn poll_output(&mut self) -> Option<RtcOutput> {
        self.outputs.pop_front()
    }

    /// Opens a reliable, ordered DataChannel on `stream_id`.
    pub fn open_data_channel(&mut self, stream_id: u16, label: impl Into<String>) -> Result<()> {
        self.sctp.open_channel(stream_id, label)?;
        self.drain_sctp();
        Ok(())
    }

    /// Sends a DataChannel message on an established stream.
    pub fn send_data_channel_message(
        &mut self,
        stream_id: u16,
        is_text: bool,
        payload: Vec<u8>,
    ) -> Result<()> {
        self.sctp.send_message(stream_id, is_text, payload)?;
        self.drain_sctp();
        Ok(())
    }

    /// Encrypts and queues an encoded audio or video packet as SRTP.
    pub fn send_media_packet(&mut self, packet: &EncodedMediaPacket) -> Result<()> {
        let pair = self
            .ice
            .nominated_pair()
            .ok_or_else(|| RtcError::InvalidState("no nominated ICE pair".to_owned()))?;
        let local = SocketAddr::new(pair.local.address, pair.local.port);
        let remote = SocketAddr::new(pair.remote.address, pair.remote.port);

        let mut rtp = RtpPacket::new(
            packet.payload_type,
            packet.sequence_number,
            packet.timestamp,
            packet.ssrc,
            packet.payload.clone(),
        );
        rtp.set_twcc_seq(3, self.next_twcc_seq);
        self.next_twcc_seq = self.next_twcc_seq.wrapping_add(1);
        let raw_rtp = rtp.encode()?;
        let srtp = self.srtp_out.protect_rtp(&raw_rtp)?;
        self.outputs.push_back(RtcOutput::Transmit {
            local,
            remote,
            payload: srtp,
        });
        Ok(())
    }

    /// Encrypts and queues an RTCP packet as SRTCP.
    pub fn send_rtcp(&mut self, rtcp: &RtcpPacket) -> Result<()> {
        let pair = self
            .ice
            .nominated_pair()
            .ok_or_else(|| RtcError::InvalidState("no nominated ICE pair".to_owned()))?;
        let local = SocketAddr::new(pair.local.address, pair.local.port);
        let remote = SocketAddr::new(pair.remote.address, pair.remote.port);

        let raw = rtcp.encode()?;
        let srtcp = self.srtp_out.protect_rtcp(&raw)?;
        self.outputs.push_back(RtcOutput::Transmit {
            local,
            remote,
            payload: srtcp,
        });
        Ok(())
    }

    /// Feeds a raw network datagram into the session state machine (RFC 7983 demux).
    pub fn handle_input(&mut self, packet: IncomingPacket, now: Instant) -> Result<()> {
        let Some(&first) = packet.payload.first() else {
            return Err(RtcError::short("incoming datagram", 1, 0));
        };

        if first <= 3 && StunMessage::is_stun(&packet.payload) {
            self.ice
                .handle_stun(&packet.payload, packet.local, packet.remote, now)?;
            self.drain_ice();
            return Ok(());
        }

        if first == DTLS_APP_DATA_BYTE {
            self.sctp.handle_packet(&packet.payload[1..])?;
            self.drain_sctp();
            return Ok(());
        }

        if (128..=191).contains(&first) {
            if RtpPacket::is_rtcp(&packet.payload) {
                let raw = self.srtp_in.unprotect_rtcp(&packet.payload)?;
                let rtcp = RtcpPacket::decode(&raw)?;
                self.outputs.push_back(RtcOutput::RtcpPacket(rtcp));
            } else {
                let raw = self.srtp_in.unprotect_rtp(&packet.payload)?;
                let rtp = RtpPacket::decode(&raw)?;
                let kind = if rtp.payload_type == self.video_pt {
                    MediaTrackKind::Video
                } else if rtp.payload_type == self.audio_pt {
                    MediaTrackKind::Audio
                } else {
                    return Err(RtcError::InvalidRtp(format!(
                        "unknown RTP payload type: {}",
                        rtp.payload_type
                    )));
                };
                self.outputs
                    .push_back(RtcOutput::MediaPacket(EncodedMediaPacket {
                        kind,
                        payload_type: rtp.payload_type,
                        sequence_number: rtp.sequence_number,
                        timestamp: rtp.timestamp,
                        ssrc: rtp.ssrc,
                        route: PacketRoute::CopiedBuffer,
                        payload: rtp.payload,
                    }));
            }
            return Ok(());
        }

        Err(RtcError::InvalidState(format!(
            "unrecognized packet leading byte: {first:#x}"
        )))
    }

    /// Closes the session and queues an SCTP `SHUTDOWN`.
    pub fn close(&mut self) {
        self.sctp.close();
        self.drain_sctp();
        self.set_state(SessionState::Closed);
    }

    fn set_state(&mut self, next: SessionState) {
        if self.state != next {
            self.state = next;
            self.outputs.push_back(RtcOutput::StateChanged(next));
        }
    }

    fn drain_ice(&mut self) {
        while let Some(tx) = self.ice.poll_transmit() {
            self.outputs.push_back(RtcOutput::Transmit {
                local: tx.local,
                remote: tx.remote,
                payload: tx.payload,
            });
        }
        while let Some(ev) = self.ice.poll_event() {
            match ev {
                IceEvent::PairNominated { .. } => {
                    self.set_state(SessionState::Connected);
                    if self.ice.role() == IceRole::Controlling && !self.sctp_started {
                        self.sctp_started = true;
                        self.sctp.connect();
                    }
                }
                IceEvent::ConsentExpired => {
                    self.outputs.push_back(RtcOutput::ConsentExpired);
                }
            }
        }
        self.drain_sctp();
    }

    fn drain_sctp(&mut self) {
        let Some((local, remote)) = self.ice.nominated_pair().map(|p| {
            (
                SocketAddr::new(p.local.address, p.local.port),
                SocketAddr::new(p.remote.address, p.remote.port),
            )
        }) else {
            return;
        };
        while let Some(pkt) = self.sctp.poll_transmit() {
            let mut wrapped = Vec::with_capacity(1 + pkt.len());
            wrapped.push(DTLS_APP_DATA_BYTE);
            wrapped.extend_from_slice(&pkt);
            self.outputs.push_back(RtcOutput::Transmit {
                local,
                remote,
                payload: wrapped,
            });
        }
        while let Some(ev) = self.sctp.poll_event() {
            match ev {
                SctpEvent::Established => {}
                SctpEvent::ChannelOpen { stream_id, label } => {
                    self.outputs
                        .push_back(RtcOutput::DataChannelOpen { stream_id, label });
                }
                SctpEvent::Message {
                    stream_id,
                    is_text,
                    payload,
                } => {
                    self.outputs.push_back(RtcOutput::DataChannelMessage {
                        stream_id,
                        is_text,
                        payload,
                    });
                }
                SctpEvent::Closed => {
                    self.set_state(SessionState::Closed);
                }
            }
        }
    }
}
