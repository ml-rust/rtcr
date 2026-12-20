//! `rtcr` — pure-Rust, sans-I/O WebRTC protocol library.
//!
//! Provides RFC-aligned implementations of SDP offer/answer, STUN, ICE,
//! RTP/RTCP (including TWCC), GCC-style bandwidth estimation, SRTP/SRTCP,
//! SCTP/DCEP DataChannels, and a runtime-agnostic [`RtcSession`] state machine.

mod congestion;
mod crypto;
mod error;
mod ice;
mod rtcp;
mod rtp;
mod sctp;
mod sctp_wire;
mod sdp;
mod session;
mod srtp;
mod stun;

pub use congestion::{BandwidthEstimate, BandwidthEstimator, BandwidthState};
pub use error::{Result, RtcError};
pub use ice::{
    CandidatePair, CandidatePairState, DEFAULT_CHECK_INTERVAL, DEFAULT_CONSENT_INTERVAL,
    DEFAULT_CONSENT_TIMEOUT, IceAgent, IceEvent, IceRole, IceTransmit, candidate_priority,
    pair_priority,
};
pub use rtcp::{
    Fir, Nack, PT_PSFB, PT_RR, PT_RTPFB, PT_SR, Pli, ReceiverReport, ReceptionReport, RtcpPacket,
    SenderReport, TwccFeedback, TwccPacketStatus,
};
pub use rtp::{ONE_BYTE_EXT_PROFILE, RtpExtension, RtpPacket};
pub use sctp::{
    CHUNK_COOKIE_ACK, CHUNK_COOKIE_ECHO, CHUNK_DATA, CHUNK_HEARTBEAT, CHUNK_HEARTBEAT_ACK,
    CHUNK_INIT, CHUNK_INIT_ACK, CHUNK_SACK, CHUNK_SHUTDOWN, CHUNK_SHUTDOWN_ACK,
    CHUNK_SHUTDOWN_COMPLETE, ChannelType, DCEP_ACK, DCEP_OPEN, DataChannelOpen, DataChunk,
    InitChunk, PPID_BINARY, PPID_DCEP, PPID_STRING, SCTP_HEADER_LEN, SackChunk, SctpAssociation,
    SctpChunk, SctpEvent, SctpPacket, SctpState,
};
pub use sdp::{
    CandidateType, DtlsFingerprint, DtlsSetupRole, Fmtp, IceCandidate, MediaDescription,
    MediaDirection, MediaKind, RtpMap, SessionDescription,
};
pub use session::{
    EncodedMediaPacket, IncomingPacket, MediaTrackKind, PacketRoute, RtcOutput, RtcSession,
    SessionConfig, SessionState,
};
pub use srtp::{
    ReplayWindow, SRTP_AUTH_TAG_LEN, SRTP_MASTER_KEY_LEN, SRTP_MASTER_SALT_LEN, SessionKeys,
    SrtpContext,
};
pub use stun::{
    STUN_BINDING_ERROR, STUN_BINDING_REQUEST, STUN_BINDING_RESPONSE, STUN_FINGERPRINT_XOR,
    STUN_HEADER_LEN, STUN_MAGIC_COOKIE, StunAttribute, StunClass, StunMessage,
};
