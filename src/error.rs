//! Error types for the `rtcr` WebRTC library.

use std::error::Error;
use std::fmt;

/// Convenience result alias for `rtcr` operations.
pub type Result<T> = std::result::Result<T, RtcError>;

/// Typed error returned by all fallible `rtcr` operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RtcError {
    /// Input buffer was shorter than required by the protocol framing.
    BufferTooShort {
        /// Human-readable protocol context.
        context: &'static str,
        /// Minimum bytes required.
        expected: usize,
        /// Bytes actually available.
        actual: usize,
    },
    /// Malformed or invalid SDP syntax or semantics.
    InvalidSdp(String),
    /// Malformed or invalid STUN message.
    InvalidStun(String),
    /// STUN authentication (`MESSAGE-INTEGRITY`) failed.
    StunIntegrityMismatch,
    /// STUN `FINGERPRINT` CRC-32 mismatch.
    StunFingerprintMismatch,
    /// ICE configuration or state error.
    InvalidIce(String),
    /// Malformed or invalid RTP packet.
    InvalidRtp(String),
    /// Malformed or invalid RTCP packet.
    InvalidRtcp(String),
    /// SRTP key derivation or profile error.
    InvalidSrtp(String),
    /// SRTP authentication tag verification failed.
    SrtpAuthFailed,
    /// SRTP replay window rejected a duplicate or too-old packet.
    SrtpReplayDetected,
    /// Malformed or invalid SCTP packet or chunk.
    InvalidSctp(String),
    /// SCTP CRC-32C checksum mismatch.
    SctpChecksumMismatch,
    /// Malformed or invalid DCEP DataChannel message.
    InvalidDataChannel(String),
    /// Session state does not permit the requested operation.
    InvalidState(String),
}

impl RtcError {
    /// Constructs a [`RtcError::BufferTooShort`] error.
    pub fn short(context: &'static str, expected: usize, actual: usize) -> Self {
        Self::BufferTooShort {
            context,
            expected,
            actual,
        }
    }
}

impl fmt::Display for RtcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BufferTooShort {
                context,
                expected,
                actual,
            } => write!(
                f,
                "buffer too short in {context}: expected at least {expected} bytes, got {actual}"
            ),
            Self::InvalidSdp(msg) => write!(f, "invalid SDP: {msg}"),
            Self::InvalidStun(msg) => write!(f, "invalid STUN message: {msg}"),
            Self::StunIntegrityMismatch => write!(f, "STUN MESSAGE-INTEGRITY mismatch"),
            Self::StunFingerprintMismatch => write!(f, "STUN FINGERPRINT mismatch"),
            Self::InvalidIce(msg) => write!(f, "invalid ICE state or input: {msg}"),
            Self::InvalidRtp(msg) => write!(f, "invalid RTP packet: {msg}"),
            Self::InvalidRtcp(msg) => write!(f, "invalid RTCP packet: {msg}"),
            Self::InvalidSrtp(msg) => write!(f, "invalid SRTP state or input: {msg}"),
            Self::SrtpAuthFailed => write!(f, "SRTP authentication failed"),
            Self::SrtpReplayDetected => write!(f, "SRTP replay detected"),
            Self::InvalidSctp(msg) => write!(f, "invalid SCTP packet: {msg}"),
            Self::SctpChecksumMismatch => write!(f, "SCTP CRC-32C checksum mismatch"),
            Self::InvalidDataChannel(msg) => write!(f, "invalid DataChannel message: {msg}"),
            Self::InvalidState(msg) => write!(f, "invalid session state: {msg}"),
        }
    }
}

impl Error for RtcError {}
