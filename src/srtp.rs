//! RFC 3711 SRTP/SRTCP key derivation, replay protection, and AEAD-style auth+encrypt.
//!
//! Implements the `AES_CM_128_HMAC_SHA1_80` protection profile with a 64-bit
//! sliding-window replay detector.

use std::collections::HashMap;

use crate::crypto::{
    aes128_ctr_xor, aes128_encrypt_block, constant_time_eq, hmac_sha1, hmac_sha1_parts,
};
use crate::error::{Result, RtcError};

/// SRTP master key length in bytes for `AES_CM_128_HMAC_SHA1_80`.
pub const SRTP_MASTER_KEY_LEN: usize = 16;
/// SRTP master salt length in bytes.
pub const SRTP_MASTER_SALT_LEN: usize = 14;
/// Truncated HMAC-SHA1 authentication tag length (80 bits / 10 bytes).
pub const SRTP_AUTH_TAG_LEN: usize = 10;
/// SRTCP index field length in bytes (E-flag + 31-bit index).
const SRTCP_INDEX_LEN: usize = 4;

const LABEL_RTP_ENC: u8 = 0x00;
const LABEL_RTP_AUTH: u8 = 0x01;
const LABEL_RTP_SALT: u8 = 0x02;
const LABEL_RTCP_ENC: u8 = 0x03;
const LABEL_RTCP_AUTH: u8 = 0x04;
const LABEL_RTCP_SALT: u8 = 0x05;

/// Derived RFC 3711 session keys for either SRTP or SRTCP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionKeys {
    /// 128-bit AES-CM session encryption key.
    pub enc_key: [u8; 16],
    /// 160-bit HMAC-SHA1 session authentication key.
    pub auth_key: [u8; 20],
    /// 112-bit session salt.
    pub salt: [u8; 14],
}

/// 64-bit sliding-window replay detector (RFC 3711 §3.3.2).
#[derive(Debug, Clone)]
pub struct ReplayWindow {
    initialized: bool,
    max_index: u64,
    mask: u64,
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayWindow {
    /// Creates an empty replay window.
    pub fn new() -> Self {
        Self {
            initialized: false,
            max_index: 0,
            mask: 0,
        }
    }

    /// Checks whether `index` is acceptable without advancing the window.
    pub fn check(&self, index: u64) -> bool {
        if !self.initialized {
            return true;
        }
        if index > self.max_index {
            return true;
        }
        let delta = self.max_index - index;
        if delta >= 64 {
            return false;
        }
        (self.mask & (1u64 << delta)) == 0
    }

    /// Records `index` as seen after authentication succeeds.
    pub fn accept(&mut self, index: u64) {
        if !self.initialized {
            self.initialized = true;
            self.max_index = index;
            self.mask = 1;
            return;
        }
        if index > self.max_index {
            let shift = index - self.max_index;
            self.mask = if shift >= 64 {
                1
            } else {
                (self.mask << shift) | 1
            };
            self.max_index = index;
        } else {
            let delta = self.max_index - index;
            if delta < 64 {
                self.mask |= 1u64 << delta;
            }
        }
    }
}

/// Per-SSRC SRTP state tracking rollover counter and replay window.
#[derive(Debug, Default)]
struct SsrcState {
    roc: u32,
    highest_seq: u16,
    initialized: bool,
    replay: ReplayWindow,
}

/// RFC 3711 SRTP/SRTCP cryptographic context.
#[derive(Debug)]
pub struct SrtpContext {
    rtp_keys: SessionKeys,
    rtcp_keys: SessionKeys,
    rtp_state: HashMap<u32, SsrcState>,
    rtcp_send_index: u32,
    rtcp_replay: ReplayWindow,
}

impl SrtpContext {
    /// Constructs a new SRTP context from a 16-byte master key and 14-byte master salt.
    pub fn new(
        master_key: [u8; SRTP_MASTER_KEY_LEN],
        master_salt: [u8; SRTP_MASTER_SALT_LEN],
    ) -> Self {
        let rtp_keys = SessionKeys {
            enc_key: kdf_16(&master_key, &master_salt, LABEL_RTP_ENC),
            auth_key: kdf_20(&master_key, &master_salt, LABEL_RTP_AUTH),
            salt: kdf_14(&master_key, &master_salt, LABEL_RTP_SALT),
        };
        let rtcp_keys = SessionKeys {
            enc_key: kdf_16(&master_key, &master_salt, LABEL_RTCP_ENC),
            auth_key: kdf_20(&master_key, &master_salt, LABEL_RTCP_AUTH),
            salt: kdf_14(&master_key, &master_salt, LABEL_RTCP_SALT),
        };
        Self {
            rtp_keys,
            rtcp_keys,
            rtp_state: HashMap::new(),
            rtcp_send_index: 0,
            rtcp_replay: ReplayWindow::new(),
        }
    }

    /// Returns the derived SRTP session keys.
    pub fn rtp_keys(&self) -> &SessionKeys {
        &self.rtp_keys
    }

    /// Returns the derived SRTCP session keys.
    pub fn rtcp_keys(&self) -> &SessionKeys {
        &self.rtcp_keys
    }

    /// Returns the number of authenticated RTP SSRCs currently tracked.
    pub fn tracked_ssrc_count(&self) -> usize {
        self.rtp_state.len()
    }

    /// Encrypts and authenticates an RTP packet in place, returning the SRTP wire bytes.
    pub fn protect_rtp(&mut self, rtp_packet: &[u8]) -> Result<Vec<u8>> {
        let (header_len, seq, ssrc) = parse_rtp_meta(rtp_packet)?;
        let state = self.rtp_state.entry(ssrc).or_default();
        let roc = estimate_roc(state, seq)
            .ok_or_else(|| RtcError::InvalidSrtp("SRTP ROC out of range".to_owned()))?;
        let index = (u64::from(roc) << 16) | u64::from(seq);
        update_seq_state(state, seq, roc);

        let mut out = rtp_packet.to_vec();
        let iv = rtp_iv(&self.rtp_keys.salt, ssrc, index);
        aes128_ctr_xor(&self.rtp_keys.enc_key, iv, &mut out[header_len..]);

        let tag = compute_auth_tag(&self.rtp_keys.auth_key, &out, roc);
        out.extend_from_slice(&tag);
        Ok(out)
    }

    /// Verifies, checks replay protection, and decrypts an SRTP packet.
    pub fn unprotect_rtp(&mut self, srtp_packet: &[u8]) -> Result<Vec<u8>> {
        if srtp_packet.len() < 12 + SRTP_AUTH_TAG_LEN {
            return Err(RtcError::short(
                "SRTP packet",
                12 + SRTP_AUTH_TAG_LEN,
                srtp_packet.len(),
            ));
        }
        let payload_end = srtp_packet.len() - SRTP_AUTH_TAG_LEN;
        let protected = &srtp_packet[..payload_end];
        let tag = &srtp_packet[payload_end..];
        let (header_len, seq, ssrc) = parse_rtp_meta(protected)?;

        // Check existing state read-only so unauthenticated packets never allocate state.
        let roc = match self.rtp_state.get(&ssrc) {
            Some(state) => estimate_roc(state, seq).ok_or(RtcError::SrtpReplayDetected)?,
            None => 0,
        };
        let index = (u64::from(roc) << 16) | u64::from(seq);

        if let Some(state) = self.rtp_state.get(&ssrc)
            && !state.replay.check(index)
        {
            return Err(RtcError::SrtpReplayDetected);
        }
        let expected = compute_auth_tag(&self.rtp_keys.auth_key, protected, roc);
        if !constant_time_eq(&expected, tag) {
            return Err(RtcError::SrtpAuthFailed);
        }

        let state = self.rtp_state.entry(ssrc).or_default();
        state.replay.accept(index);
        update_seq_state(state, seq, roc);

        let mut plain = protected.to_vec();
        let iv = rtp_iv(&self.rtp_keys.salt, ssrc, index);
        aes128_ctr_xor(&self.rtp_keys.enc_key, iv, &mut plain[header_len..]);
        Ok(plain)
    }

    /// Encrypts and authenticates an RTCP packet per RFC 3711 §3.4.
    pub fn protect_rtcp(&mut self, rtcp_packet: &[u8]) -> Result<Vec<u8>> {
        if rtcp_packet.len() < 8 {
            return Err(RtcError::short("RTCP packet", 8, rtcp_packet.len()));
        }
        if self.rtcp_send_index > 0x7FFF_FFFF {
            return Err(RtcError::InvalidSrtp(
                "SRTCP send index exhausted (31-bit limit reached)".to_owned(),
            ));
        }
        let ssrc = u32::from_be_bytes([
            rtcp_packet[4],
            rtcp_packet[5],
            rtcp_packet[6],
            rtcp_packet[7],
        ]);
        let index = self.rtcp_send_index;
        self.rtcp_send_index += 1;

        let mut out = rtcp_packet.to_vec();
        let iv = rtp_iv(&self.rtcp_keys.salt, ssrc, u64::from(index));
        aes128_ctr_xor(&self.rtcp_keys.enc_key, iv, &mut out[8..]);

        // Set E=1 (encrypted) bit in SRTCP index word.
        let index_word = (index | 0x8000_0000).to_be_bytes();
        out.extend_from_slice(&index_word);

        let full_tag = hmac_sha1(&self.rtcp_keys.auth_key, &out);
        out.extend_from_slice(&full_tag[..SRTP_AUTH_TAG_LEN]);
        Ok(out)
    }

    /// Verifies, checks replay protection, and decrypts an SRTCP packet.
    pub fn unprotect_rtcp(&mut self, srtcp_packet: &[u8]) -> Result<Vec<u8>> {
        let min_len = 8 + SRTCP_INDEX_LEN + SRTP_AUTH_TAG_LEN;
        if srtcp_packet.len() < min_len {
            return Err(RtcError::short("SRTCP packet", min_len, srtcp_packet.len()));
        }
        let tag_start = srtcp_packet.len() - SRTP_AUTH_TAG_LEN;
        let index_start = tag_start - SRTCP_INDEX_LEN;
        let signed_part = &srtcp_packet[..tag_start];
        let tag = &srtcp_packet[tag_start..];
        let index_word = u32::from_be_bytes([
            srtcp_packet[index_start],
            srtcp_packet[index_start + 1],
            srtcp_packet[index_start + 2],
            srtcp_packet[index_start + 3],
        ]);
        let encrypted = (index_word & 0x8000_0000) != 0;
        let index = u64::from(index_word & 0x7FFF_FFFF);

        if !self.rtcp_replay.check(index) {
            return Err(RtcError::SrtpReplayDetected);
        }
        let full_tag = hmac_sha1(&self.rtcp_keys.auth_key, signed_part);
        if !constant_time_eq(&full_tag[..SRTP_AUTH_TAG_LEN], tag) {
            return Err(RtcError::SrtpAuthFailed);
        }
        self.rtcp_replay.accept(index);

        let mut plain = srtcp_packet[..index_start].to_vec();
        if encrypted {
            let ssrc = u32::from_be_bytes([plain[4], plain[5], plain[6], plain[7]]);
            let iv = rtp_iv(&self.rtcp_keys.salt, ssrc, index);
            aes128_ctr_xor(&self.rtcp_keys.enc_key, iv, &mut plain[8..]);
        }
        Ok(plain)
    }
}

fn kdf_block(
    master_key: &[u8; 16],
    master_salt: &[u8; 14],
    label: u8,
    block_index: u16,
) -> [u8; 16] {
    let mut x = [0u8; 16];
    x[..14].copy_from_slice(master_salt);
    x[7] ^= label;
    let idx_bytes = block_index.to_be_bytes();
    x[14] ^= idx_bytes[0];
    x[15] ^= idx_bytes[1];
    aes128_encrypt_block(master_key, &x)
}

fn kdf_16(master_key: &[u8; 16], master_salt: &[u8; 14], label: u8) -> [u8; 16] {
    kdf_block(master_key, master_salt, label, 0)
}

fn kdf_14(master_key: &[u8; 16], master_salt: &[u8; 14], label: u8) -> [u8; 14] {
    let block = kdf_block(master_key, master_salt, label, 0);
    let mut out = [0u8; 14];
    out.copy_from_slice(&block[..14]);
    out
}

fn kdf_20(master_key: &[u8; 16], master_salt: &[u8; 14], label: u8) -> [u8; 20] {
    let b0 = kdf_block(master_key, master_salt, label, 0);
    let b1 = kdf_block(master_key, master_salt, label, 1);
    let mut out = [0u8; 20];
    out[..16].copy_from_slice(&b0);
    out[16..20].copy_from_slice(&b1[..4]);
    out
}

fn rtp_iv(salt: &[u8; 14], ssrc: u32, index: u64) -> [u8; 16] {
    let mut iv = [0u8; 16];
    iv[..14].copy_from_slice(salt);
    let ssrc_bytes = ssrc.to_be_bytes();
    for i in 0..4 {
        iv[4 + i] ^= ssrc_bytes[i];
    }
    let idx_bytes = index.to_be_bytes();
    // 48-bit index occupies bytes 8..14 of the IV (shifted left by 16 bits).
    for i in 0..6 {
        iv[8 + i] ^= idx_bytes[2 + i];
    }
    iv
}

fn compute_auth_tag(auth_key: &[u8; 20], packet: &[u8], roc: u32) -> [u8; SRTP_AUTH_TAG_LEN] {
    let roc_bytes = roc.to_be_bytes();
    let full = hmac_sha1_parts(auth_key, &[packet, &roc_bytes]);
    let mut tag = [0u8; SRTP_AUTH_TAG_LEN];
    tag.copy_from_slice(&full[..SRTP_AUTH_TAG_LEN]);
    tag
}

fn parse_rtp_meta(pkt: &[u8]) -> Result<(usize, u16, u32)> {
    if pkt.len() < 12 {
        return Err(RtcError::short("RTP header", 12, pkt.len()));
    }
    let cc = usize::from(pkt[0] & 0x0F);
    let has_ext = (pkt[0] & 0x10) != 0;
    let mut header_len = 12 + cc * 4;
    if pkt.len() < header_len {
        return Err(RtcError::short("RTP CSRC list", header_len, pkt.len()));
    }
    if has_ext {
        if pkt.len() < header_len + 4 {
            return Err(RtcError::short(
                "RTP extension header",
                header_len + 4,
                pkt.len(),
            ));
        }
        let ext_words = usize::from(u16::from_be_bytes([
            pkt[header_len + 2],
            pkt[header_len + 3],
        ]));
        header_len += 4 + ext_words * 4;
        if pkt.len() < header_len {
            return Err(RtcError::short("RTP extension body", header_len, pkt.len()));
        }
    }
    let seq = u16::from_be_bytes([pkt[2], pkt[3]]);
    let ssrc = u32::from_be_bytes([pkt[8], pkt[9], pkt[10], pkt[11]]);
    Ok((header_len, seq, ssrc))
}

fn estimate_roc(state: &SsrcState, seq: u16) -> Option<u32> {
    if !state.initialized {
        return Some(0);
    }
    let s_l = state.highest_seq;
    if s_l < 32_768 {
        if seq > s_l && seq - s_l > 32_768 {
            state.roc.checked_sub(1)
        } else {
            Some(state.roc)
        }
    } else if s_l - 32_768 > seq {
        state.roc.checked_add(1)
    } else {
        Some(state.roc)
    }
}

fn update_seq_state(state: &mut SsrcState, seq: u16, roc: u32) {
    if !state.initialized {
        state.initialized = true;
        state.highest_seq = seq;
        state.roc = 0;
        return;
    }
    if roc > state.roc || (roc == state.roc && seq > state.highest_seq) {
        state.roc = roc;
        state.highest_seq = seq;
    }
}
