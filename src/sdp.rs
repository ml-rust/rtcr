//! RFC 4566 / RFC 8829 SDP offer/answer parser and serializer.

use std::fmt;
use std::net::IpAddr;

use crate::error::{Result, RtcError};

/// DTLS setup role (`a=setup`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DtlsSetupRole {
    /// Endpoint initiates DTLS handshake.
    Active,
    /// Endpoint waits for peer to initiate DTLS handshake.
    Passive,
    /// Endpoint accepts either active or passive role.
    ActPass,
    /// Hold connection without starting DTLS.
    HoldConn,
}

impl DtlsSetupRole {
    /// Returns the SDP attribute token for this role.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Passive => "passive",
            Self::ActPass => "actpass",
            Self::HoldConn => "holdconn",
        }
    }

    /// Parses an `a=setup` value.
    pub fn parse(value: &str) -> Result<Self> {
        match value.trim() {
            "active" => Ok(Self::Active),
            "passive" => Ok(Self::Passive),
            "actpass" => Ok(Self::ActPass),
            "holdconn" => Ok(Self::HoldConn),
            other => Err(RtcError::InvalidSdp(format!("unknown setup role: {other}"))),
        }
    }
}

/// DTLS certificate fingerprint (`a=fingerprint`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DtlsFingerprint {
    /// Hash algorithm name (for example `sha-256`).
    pub algorithm: String,
    /// Colon-separated uppercase hex digest.
    pub value: String,
}

impl DtlsFingerprint {
    /// Creates a new DTLS fingerprint.
    pub fn new(algorithm: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            algorithm: algorithm.into(),
            value: value.into(),
        }
    }

    /// Parses `<algorithm> <hex-digest>` from an `a=fingerprint` value.
    pub fn parse(raw: &str) -> Result<Self> {
        let (alg, val) = raw
            .trim()
            .split_once(' ')
            .ok_or_else(|| RtcError::InvalidSdp(format!("invalid fingerprint: {raw}")))?;
        Ok(Self {
            algorithm: alg.to_owned(),
            value: val.trim().to_owned(),
        })
    }
}

/// Media direction attribute (`a=sendrecv`, etc.).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaDirection {
    /// Both send and receive media.
    SendRecv,
    /// Send media only.
    SendOnly,
    /// Receive media only.
    RecvOnly,
    /// Neither send nor receive.
    Inactive,
}

impl MediaDirection {
    /// Returns the SDP attribute token.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SendRecv => "sendrecv",
            Self::SendOnly => "sendonly",
            Self::RecvOnly => "recvonly",
            Self::Inactive => "inactive",
        }
    }
}

/// SDP `m=` media kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaKind {
    /// Audio stream (`m=audio`).
    Audio,
    /// Video stream (`m=video`).
    Video,
    /// Application / SCTP DataChannel (`m=application`).
    Application,
}

impl MediaKind {
    /// Returns the SDP media kind string.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Audio => "audio",
            Self::Video => "video",
            Self::Application => "application",
        }
    }

    /// Parses an SDP media kind string.
    pub fn parse(value: &str) -> Result<Self> {
        match value.trim() {
            "audio" => Ok(Self::Audio),
            "video" => Ok(Self::Video),
            "application" => Ok(Self::Application),
            other => Err(RtcError::InvalidSdp(format!(
                "unsupported media kind: {other}"
            ))),
        }
    }
}

/// ICE candidate type (RFC 8445).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CandidateType {
    /// Host address candidate.
    Host,
    /// Server-reflexive candidate learned via STUN.
    Srflx,
    /// Peer-reflexive candidate learned during connectivity checks.
    Prflx,
    /// Relayed candidate via TURN.
    Relay,
}

impl CandidateType {
    /// Returns the SDP candidate type token.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::Srflx => "srflx",
            Self::Prflx => "prflx",
            Self::Relay => "relay",
        }
    }

    /// Parses an SDP candidate type token.
    pub fn parse(value: &str) -> Result<Self> {
        match value.trim() {
            "host" => Ok(Self::Host),
            "srflx" => Ok(Self::Srflx),
            "prflx" => Ok(Self::Prflx),
            "relay" => Ok(Self::Relay),
            other => Err(RtcError::InvalidSdp(format!(
                "unknown candidate type: {other}"
            ))),
        }
    }

    /// Returns the RFC 8445 default type preference value.
    pub fn type_preference(self) -> u32 {
        match self {
            Self::Host => 126,
            Self::Prflx => 110,
            Self::Srflx => 100,
            Self::Relay => 0,
        }
    }
}

/// Parsed or constructed SDP ICE candidate (`a=candidate`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IceCandidate {
    /// Foundation string used to group related candidates.
    pub foundation: String,
    /// Component ID (1 = RTP, 2 = RTCP).
    pub component: u8,
    /// Transport protocol (`udp` or `tcp`).
    pub transport: String,
    /// Candidate priority (RFC 8445).
    pub priority: u32,
    /// IP address of the candidate.
    pub address: IpAddr,
    /// Port number of the candidate.
    pub port: u16,
    /// Candidate type (`host`, `srflx`, `prflx`, `relay`).
    pub typ: CandidateType,
    /// Optional related address for `srflx`/`prflx`/`relay`.
    pub related_address: Option<IpAddr>,
    /// Optional related port for `srflx`/`prflx`/`relay`.
    pub related_port: Option<u16>,
}

impl IceCandidate {
    /// Parses the value portion of an `a=candidate:<value>` line.
    pub fn parse(raw: &str) -> Result<Self> {
        let parts: Vec<&str> = raw.split_whitespace().collect();
        if parts.len() < 8 || parts[6] != "typ" {
            return Err(RtcError::InvalidSdp(format!(
                "invalid candidate line: {raw}"
            )));
        }
        let component = parts[1].parse::<u8>().map_err(|_| {
            RtcError::InvalidSdp(format!("invalid candidate component: {}", parts[1]))
        })?;
        let priority = parts[3].parse::<u32>().map_err(|_| {
            RtcError::InvalidSdp(format!("invalid candidate priority: {}", parts[3]))
        })?;
        let address = parts[4]
            .parse::<IpAddr>()
            .map_err(|_| RtcError::InvalidSdp(format!("invalid candidate ip: {}", parts[4])))?;
        let port = parts[5]
            .parse::<u16>()
            .map_err(|_| RtcError::InvalidSdp(format!("invalid candidate port: {}", parts[5])))?;
        let typ = CandidateType::parse(parts[7])?;

        let mut related_address = None;
        let mut related_port = None;
        let mut idx = 8;
        while idx + 1 < parts.len() {
            match parts[idx] {
                "raddr" => {
                    related_address = Some(parts[idx + 1].parse::<IpAddr>().map_err(|_| {
                        RtcError::InvalidSdp(format!("invalid raddr: {}", parts[idx + 1]))
                    })?);
                }
                "rport" => {
                    related_port = Some(parts[idx + 1].parse::<u16>().map_err(|_| {
                        RtcError::InvalidSdp(format!("invalid rport: {}", parts[idx + 1]))
                    })?);
                }
                _ => {}
            }
            idx += 2;
        }

        Ok(Self {
            foundation: parts[0].to_owned(),
            component,
            transport: parts[2].to_ascii_lowercase(),
            priority,
            address,
            port,
            typ,
            related_address,
            related_port,
        })
    }

    /// Formats the candidate as the value of an `a=candidate:<value>` line.
    pub fn to_sdp_value(&self) -> String {
        let mut out = format!(
            "{} {} {} {} {} {} typ {}",
            self.foundation,
            self.component,
            self.transport,
            self.priority,
            self.address,
            self.port,
            self.typ.as_str()
        );
        if let Some(addr) = self.related_address {
            out.push_str(&format!(" raddr {addr}"));
        }
        if let Some(port) = self.related_port {
            out.push_str(&format!(" rport {port}"));
        }
        out
    }
}

/// RTP payload mapping (`a=rtpmap`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtpMap {
    /// Dynamic or static payload type.
    pub payload_type: u8,
    /// Codec encoding name (for example `opus`, `VP8`, `H264`).
    pub encoding: String,
    /// RTP clock rate in Hz.
    pub clock_rate: u32,
    /// Optional encoding parameters (for example channel count `2`).
    pub params: Option<String>,
}

impl RtpMap {
    /// Parses `<pt> <encoding>/<clock>[/<params>]`.
    pub fn parse(raw: &str) -> Result<Self> {
        let (pt_str, rest) = raw
            .trim()
            .split_once(' ')
            .ok_or_else(|| RtcError::InvalidSdp(format!("invalid rtpmap: {raw}")))?;
        let payload_type = pt_str
            .parse::<u8>()
            .map_err(|_| RtcError::InvalidSdp(format!("invalid rtpmap payload type: {pt_str}")))?;
        let mut fields = rest.split('/');
        let encoding = fields
            .next()
            .ok_or_else(|| RtcError::InvalidSdp(format!("missing rtpmap encoding: {raw}")))?;
        let clock_str = fields
            .next()
            .ok_or_else(|| RtcError::InvalidSdp(format!("missing rtpmap clock rate: {raw}")))?;
        let clock_rate = clock_str
            .parse::<u32>()
            .map_err(|_| RtcError::InvalidSdp(format!("invalid rtpmap clock rate: {clock_str}")))?;
        let params = fields.next().map(str::to_owned);
        Ok(Self {
            payload_type,
            encoding: encoding.to_owned(),
            clock_rate,
            params,
        })
    }

    /// Formats the `a=rtpmap` attribute value.
    pub fn to_sdp_value(&self) -> String {
        match &self.params {
            Some(p) => format!(
                "{} {}/{}/{}",
                self.payload_type, self.encoding, self.clock_rate, p
            ),
            None => format!(
                "{} {}/{}",
                self.payload_type, self.encoding, self.clock_rate
            ),
        }
    }
}

/// Codec format parameters (`a=fmtp`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fmtp {
    /// Payload type this `fmtp` line applies to.
    pub payload_type: u8,
    /// Raw semicolon-delimited parameters.
    pub parameters: String,
}

impl Fmtp {
    /// Parses `<pt> <parameters>`.
    pub fn parse(raw: &str) -> Result<Self> {
        let (pt_str, params) = raw
            .trim()
            .split_once(' ')
            .ok_or_else(|| RtcError::InvalidSdp(format!("invalid fmtp: {raw}")))?;
        let payload_type = pt_str
            .parse::<u8>()
            .map_err(|_| RtcError::InvalidSdp(format!("invalid fmtp payload type: {pt_str}")))?;
        Ok(Self {
            payload_type,
            parameters: params.trim().to_owned(),
        })
    }
}

/// One SDP media section (`m=`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaDescription {
    /// Media kind (`audio`, `video`, `application`).
    pub kind: MediaKind,
    /// Transport port number.
    pub port: u16,
    /// Transport protocol (for example `UDP/TLS/RTP/SAVPF` or `UDP/DTLS/SCTP`).
    pub protocol: String,
    /// Format tokens on the `m=` line (payload types or `webrtc-datachannel`).
    pub formats: Vec<String>,
    /// Media identification (`a=mid`).
    pub mid: Option<String>,
    /// Media direction (`a=sendrecv`, etc.).
    pub direction: Option<MediaDirection>,
    /// ICE username fragment (`a=ice-ufrag`).
    pub ice_ufrag: Option<String>,
    /// ICE password (`a=ice-pwd`).
    pub ice_pwd: Option<String>,
    /// DTLS fingerprint (`a=fingerprint`).
    pub fingerprint: Option<DtlsFingerprint>,
    /// DTLS setup role (`a=setup`).
    pub setup: Option<DtlsSetupRole>,
    /// SCTP port for application media (`a=sctp-port`).
    pub sctp_port: Option<u16>,
    /// RTP payload maps (`a=rtpmap`).
    pub rtpmaps: Vec<RtpMap>,
    /// Format parameters (`a=fmtp`).
    pub fmtps: Vec<Fmtp>,
    /// ICE candidates (`a=candidate`).
    pub candidates: Vec<IceCandidate>,
    /// Whether `a=rtcp-mux` is present.
    pub rtcp_mux: bool,
}

impl MediaDescription {
    /// Creates an empty media description for the given kind, port, and protocol.
    pub fn new(kind: MediaKind, port: u16, protocol: impl Into<String>) -> Self {
        Self {
            kind,
            port,
            protocol: protocol.into(),
            formats: Vec::new(),
            mid: None,
            direction: None,
            ice_ufrag: None,
            ice_pwd: None,
            fingerprint: None,
            setup: None,
            sctp_port: None,
            rtpmaps: Vec::new(),
            fmtps: Vec::new(),
            candidates: Vec::new(),
            rtcp_mux: false,
        }
    }
}

/// Complete SDP session description (RFC 4566 / RFC 8829).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionDescription {
    /// SDP version (`v=`, typically `0`).
    pub version: u8,
    /// Origin line value (`o=`).
    pub origin: String,
    /// Session name (`s=`).
    pub session_name: String,
    /// Timing line value (`t=`).
    pub timing: String,
    /// Bundle group member MIDs (`a=group:BUNDLE ...`).
    pub bundle_mids: Vec<String>,
    /// Session-level ICE username fragment (`a=ice-ufrag`).
    pub ice_ufrag: Option<String>,
    /// Session-level ICE password (`a=ice-pwd`).
    pub ice_pwd: Option<String>,
    /// Session-level DTLS fingerprint (`a=fingerprint`).
    pub fingerprint: Option<DtlsFingerprint>,
    /// Session-level DTLS setup role (`a=setup`).
    pub setup: Option<DtlsSetupRole>,
    /// Media sections (`m=`).
    pub media: Vec<MediaDescription>,
}

impl SessionDescription {
    /// Creates a minimal valid SDP session description.
    pub fn new(session_id: u64) -> Self {
        Self {
            version: 0,
            origin: format!("- {session_id} 2 IN IP4 127.0.0.1"),
            session_name: "-".to_owned(),
            timing: "0 0".to_owned(),
            bundle_mids: Vec::new(),
            ice_ufrag: None,
            ice_pwd: None,
            fingerprint: None,
            setup: None,
            media: Vec::new(),
        }
    }

    /// Parses an SDP text payload into a [`SessionDescription`].
    pub fn parse(input: &str) -> Result<Self> {
        let mut sdp = Self::new(0);
        let mut seen_version = false;

        for raw_line in input.lines() {
            let line = raw_line.trim_end_matches('\r');
            if line.is_empty() {
                continue;
            }
            let (key, value) = line
                .split_once('=')
                .ok_or_else(|| RtcError::InvalidSdp(format!("missing '=' in line: {line}")))?;
            match key {
                "v" => {
                    sdp.version = value
                        .parse::<u8>()
                        .map_err(|_| RtcError::InvalidSdp(format!("invalid version: {value}")))?;
                    seen_version = true;
                }
                "o" => sdp.origin = value.to_owned(),
                "s" => sdp.session_name = value.to_owned(),
                "t" => sdp.timing = value.to_owned(),
                "m" => {
                    let media = parse_media_line(value)?;
                    sdp.media.push(media);
                }
                "a" => apply_attribute(&mut sdp, value)?,
                _ => {}
            }
        }

        if !seen_version {
            return Err(RtcError::InvalidSdp("missing v= line".to_owned()));
        }
        Ok(sdp)
    }

    /// Serializes this session description using CRLF line endings.
    pub fn to_sdp_string(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("v={}\r\n", self.version));
        out.push_str(&format!("o={}\r\n", self.origin));
        out.push_str(&format!("s={}\r\n", self.session_name));
        out.push_str(&format!("t={}\r\n", self.timing));
        if !self.bundle_mids.is_empty() {
            out.push_str(&format!(
                "a=group:BUNDLE {}\r\n",
                self.bundle_mids.join(" ")
            ));
        }
        push_common_attrs(
            &mut out,
            self.ice_ufrag.as_deref(),
            self.ice_pwd.as_deref(),
            self.fingerprint.as_ref(),
            self.setup,
        );
        for m in &self.media {
            write_media_section(&mut out, m);
        }
        out
    }

    /// Returns the effective ICE credentials `(ufrag, pwd)` for the session or first media block.
    pub fn ice_credentials(&self) -> Option<(&str, &str)> {
        if let (Some(u), Some(p)) = (self.ice_ufrag.as_deref(), self.ice_pwd.as_deref()) {
            return Some((u, p));
        }
        for m in &self.media {
            if let (Some(u), Some(p)) = (m.ice_ufrag.as_deref(), m.ice_pwd.as_deref()) {
                return Some((u, p));
            }
        }
        None
    }

    /// Returns all ICE candidates across all media sections.
    pub fn all_candidates(&self) -> Vec<&IceCandidate> {
        self.media
            .iter()
            .flat_map(|m| m.candidates.iter())
            .collect()
    }
}

impl fmt::Display for SessionDescription {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_sdp_string())
    }
}

fn parse_media_line(value: &str) -> Result<MediaDescription> {
    let parts: Vec<&str> = value.split_whitespace().collect();
    if parts.len() < 4 {
        return Err(RtcError::InvalidSdp(format!("invalid m= line: {value}")));
    }
    let kind = MediaKind::parse(parts[0])?;
    let port = parts[1]
        .parse::<u16>()
        .map_err(|_| RtcError::InvalidSdp(format!("invalid media port: {}", parts[1])))?;
    let mut media = MediaDescription::new(kind, port, parts[2]);
    media.formats = parts[3..].iter().map(|s| (*s).to_owned()).collect();
    Ok(media)
}

fn apply_attribute(sdp: &mut SessionDescription, attr: &str) -> Result<()> {
    let (name, val) = match attr.split_once(':') {
        Some((n, v)) => (n, Some(v)),
        None => (attr, None),
    };

    if let Some(media) = sdp.media.last_mut() {
        apply_media_attribute(media, name, val)
    } else {
        apply_session_attribute(sdp, name, val)
    }
}

fn apply_session_attribute(
    sdp: &mut SessionDescription,
    name: &str,
    val: Option<&str>,
) -> Result<()> {
    match (name, val) {
        ("group", Some(v)) => {
            if let Some(rest) = v.strip_prefix("BUNDLE ") {
                sdp.bundle_mids = rest.split_whitespace().map(str::to_owned).collect();
            }
        }
        ("ice-ufrag", Some(v)) => sdp.ice_ufrag = Some(v.to_owned()),
        ("ice-pwd", Some(v)) => sdp.ice_pwd = Some(v.to_owned()),
        ("fingerprint", Some(v)) => sdp.fingerprint = Some(DtlsFingerprint::parse(v)?),
        ("setup", Some(v)) => sdp.setup = Some(DtlsSetupRole::parse(v)?),
        _ => {}
    }
    Ok(())
}

fn apply_media_attribute(
    media: &mut MediaDescription,
    name: &str,
    val: Option<&str>,
) -> Result<()> {
    match (name, val) {
        ("mid", Some(v)) => media.mid = Some(v.to_owned()),
        ("sendrecv", None) => media.direction = Some(MediaDirection::SendRecv),
        ("sendonly", None) => media.direction = Some(MediaDirection::SendOnly),
        ("recvonly", None) => media.direction = Some(MediaDirection::RecvOnly),
        ("inactive", None) => media.direction = Some(MediaDirection::Inactive),
        ("rtcp-mux", None) => media.rtcp_mux = true,
        ("ice-ufrag", Some(v)) => media.ice_ufrag = Some(v.to_owned()),
        ("ice-pwd", Some(v)) => media.ice_pwd = Some(v.to_owned()),
        ("fingerprint", Some(v)) => media.fingerprint = Some(DtlsFingerprint::parse(v)?),
        ("setup", Some(v)) => media.setup = Some(DtlsSetupRole::parse(v)?),
        ("sctp-port", Some(v)) => {
            let port = v
                .parse::<u16>()
                .map_err(|_| RtcError::InvalidSdp(format!("invalid sctp-port: {v}")))?;
            media.sctp_port = Some(port);
        }
        ("rtpmap", Some(v)) => media.rtpmaps.push(RtpMap::parse(v)?),
        ("fmtp", Some(v)) => media.fmtps.push(Fmtp::parse(v)?),
        ("candidate", Some(v)) => media.candidates.push(IceCandidate::parse(v)?),
        _ => {}
    }
    Ok(())
}

fn push_common_attrs(
    out: &mut String,
    ufrag: Option<&str>,
    pwd: Option<&str>,
    fingerprint: Option<&DtlsFingerprint>,
    setup: Option<DtlsSetupRole>,
) {
    if let Some(u) = ufrag {
        out.push_str(&format!("a=ice-ufrag:{u}\r\n"));
    }
    if let Some(p) = pwd {
        out.push_str(&format!("a=ice-pwd:{p}\r\n"));
    }
    if let Some(fp) = fingerprint {
        out.push_str(&format!("a=fingerprint:{} {}\r\n", fp.algorithm, fp.value));
    }
    if let Some(role) = setup {
        out.push_str(&format!("a=setup:{}\r\n", role.as_str()));
    }
}

fn write_media_section(out: &mut String, m: &MediaDescription) {
    out.push_str(&format!(
        "m={} {} {} {}\r\n",
        m.kind.as_str(),
        m.port,
        m.protocol,
        m.formats.join(" ")
    ));
    if let Some(mid) = &m.mid {
        out.push_str(&format!("a=mid:{mid}\r\n"));
    }
    if let Some(dir) = m.direction {
        out.push_str(&format!("a={}\r\n", dir.as_str()));
    }
    if m.rtcp_mux {
        out.push_str("a=rtcp-mux\r\n");
    }
    push_common_attrs(
        out,
        m.ice_ufrag.as_deref(),
        m.ice_pwd.as_deref(),
        m.fingerprint.as_ref(),
        m.setup,
    );
    if let Some(port) = m.sctp_port {
        out.push_str(&format!("a=sctp-port:{port}\r\n"));
    }
    for rm in &m.rtpmaps {
        out.push_str(&format!("a=rtpmap:{}\r\n", rm.to_sdp_value()));
    }
    for fp in &m.fmtps {
        out.push_str(&format!("a=fmtp:{} {}\r\n", fp.payload_type, fp.parameters));
    }
    for cand in &m.candidates {
        out.push_str(&format!("a=candidate:{}\r\n", cand.to_sdp_value()));
    }
}
