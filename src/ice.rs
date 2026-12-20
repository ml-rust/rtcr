//! RFC 8445 ICE candidate prioritization, checklist state machine, and consent freshness.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use crate::error::{Result, RtcError};
use crate::sdp::{CandidateType, IceCandidate};
use crate::stun::{StunAttribute, StunClass, StunMessage};

/// Maximum number of concurrent in-flight connectivity/consent checks tracked.
const MAX_IN_FLIGHT_CHECKS: usize = 8;

#[derive(Debug, Clone)]
struct PendingCheck {
    tx_id: [u8; 12],
    local: SocketAddr,
    remote: SocketAddr,
    use_candidate: bool,
}

/// Default interval between connectivity check transmissions.
pub const DEFAULT_CHECK_INTERVAL: Duration = Duration::from_millis(50);
/// Default interval between RFC 7675 consent freshness checks.
pub const DEFAULT_CONSENT_INTERVAL: Duration = Duration::from_secs(5);
/// Default timeout after which consent is considered expired.
pub const DEFAULT_CONSENT_TIMEOUT: Duration = Duration::from_secs(30);

/// ICE agent role (RFC 8445).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IceRole {
    /// Controlling agent nominates the selected candidate pair.
    Controlling,
    /// Controlled agent responds to checks and accepts nomination.
    Controlled,
}

/// State of an ICE candidate pair (RFC 8445 §6.1.2.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CandidatePairState {
    /// Waiting for another pair with the same foundation to complete.
    Frozen,
    /// Ready to send connectivity checks.
    Waiting,
    /// Connectivity check is currently in flight.
    InProgress,
    /// Connectivity check succeeded.
    Succeeded,
    /// Connectivity check failed or timed out.
    Failed,
}

/// A local/remote ICE candidate pair in the checklist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidatePair {
    /// Local candidate.
    pub local: IceCandidate,
    /// Remote candidate.
    pub remote: IceCandidate,
    /// Pair priority computed per RFC 8445 §6.1.2.3.
    pub priority: u64,
    /// Current state in the checklist state machine.
    pub state: CandidatePairState,
    /// Whether this pair has been nominated.
    pub nominated: bool,
    /// Transaction ID of the active connectivity check, if any.
    pub pending_tx: Option<[u8; 12]>,
    /// Number of connectivity check attempts sent.
    pub checks_sent: u32,
}

/// Outgoing STUN packet emitted by [`IceAgent`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IceTransmit {
    /// Destination socket address.
    pub remote: SocketAddr,
    /// Source socket address of the local candidate.
    pub local: SocketAddr,
    /// Encoded STUN packet bytes.
    pub payload: Vec<u8>,
}

/// High-level events produced by [`IceAgent`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IceEvent {
    /// A candidate pair succeeded and was nominated as the active path.
    PairNominated {
        /// Selected local socket address.
        local: SocketAddr,
        /// Selected remote socket address.
        remote: SocketAddr,
    },
    /// Consent freshness expired without a response.
    ConsentExpired,
}

/// Computes RFC 8445 §5.1.2.1 candidate priority.
pub fn candidate_priority(typ: CandidateType, local_preference: u16, component: u8) -> u32 {
    let type_pref = typ.type_preference();
    (type_pref << 24)
        | (u32::from(local_preference) << 8)
        | u32::from(256u16.saturating_sub(u16::from(component)))
}

/// Computes RFC 8445 §6.1.2.3 candidate pair priority.
pub fn pair_priority(controlling_prio: u32, controlled_prio: u32) -> u64 {
    let g = u64::from(controlling_prio.min(controlled_prio));
    let d = u64::from(controlling_prio.max(controlled_prio));
    let tie = u64::from(controlling_prio > controlled_prio);
    (g << 32) | (d << 1) | tie
}

/// Sans-I/O RFC 8445 ICE agent managing candidate pairs, checks, nomination, and consent.
#[derive(Debug)]
pub struct IceAgent {
    role: IceRole,
    local_ufrag: String,
    local_pwd: String,
    remote_ufrag: Option<String>,
    remote_pwd: Option<String>,
    tie_breaker: u64,
    local_candidates: Vec<IceCandidate>,
    remote_candidates: Vec<IceCandidate>,
    pairs: Vec<CandidatePair>,
    nominated_pair: Option<usize>,
    next_tx_counter: u64,
    next_check_at: Option<Instant>,
    last_consent_rx: Option<Instant>,
    next_consent_at: Option<Instant>,
    check_interval: Duration,
    consent_interval: Duration,
    consent_timeout: Duration,
    in_flight: VecDeque<PendingCheck>,
    outbound: VecDeque<IceTransmit>,
    events: VecDeque<IceEvent>,
}

impl IceAgent {
    /// Creates a new ICE agent with local credentials and role.
    pub fn new(
        role: IceRole,
        local_ufrag: impl Into<String>,
        local_pwd: impl Into<String>,
        tie_breaker: u64,
    ) -> Self {
        Self {
            role,
            local_ufrag: local_ufrag.into(),
            local_pwd: local_pwd.into(),
            remote_ufrag: None,
            remote_pwd: None,
            tie_breaker,
            local_candidates: Vec::new(),
            remote_candidates: Vec::new(),
            pairs: Vec::new(),
            nominated_pair: None,
            next_tx_counter: 1,
            next_check_at: None,
            last_consent_rx: None,
            next_consent_at: None,
            check_interval: DEFAULT_CHECK_INTERVAL,
            consent_interval: DEFAULT_CONSENT_INTERVAL,
            consent_timeout: DEFAULT_CONSENT_TIMEOUT,
            in_flight: VecDeque::new(),
            outbound: VecDeque::new(),
            events: VecDeque::new(),
        }
    }

    /// Sets the peer's ICE credentials (`ufrag`, `pwd`).
    pub fn set_remote_credentials(&mut self, ufrag: impl Into<String>, pwd: impl Into<String>) {
        self.remote_ufrag = Some(ufrag.into());
        self.remote_pwd = Some(pwd.into());
    }

    /// Returns the agent's current role.
    pub fn role(&self) -> IceRole {
        self.role
    }

    /// Returns the checklist of candidate pairs sorted by descending priority.
    pub fn pairs(&self) -> &[CandidatePair] {
        &self.pairs
    }

    /// Returns the nominated candidate pair, if nomination has completed.
    pub fn nominated_pair(&self) -> Option<&CandidatePair> {
        self.nominated_pair.and_then(|idx| self.pairs.get(idx))
    }

    /// Adds a local candidate and recomputes candidate pairs.
    pub fn add_local_candidate(&mut self, candidate: IceCandidate) {
        self.local_candidates.push(candidate);
        self.rebuild_pairs();
    }

    /// Adds a remote candidate and recomputes candidate pairs.
    pub fn add_remote_candidate(&mut self, candidate: IceCandidate) {
        self.remote_candidates.push(candidate);
        self.rebuild_pairs();
    }

    /// Schedules connectivity checks to begin at `now`.
    pub fn start(&mut self, now: Instant) {
        if self.next_check_at.is_none() && !self.pairs.is_empty() {
            self.next_check_at = Some(now);
        }
    }

    /// Returns the next instant at which [`IceAgent::handle_timeout`] needs to run.
    pub fn poll_timeout(&self) -> Option<Instant> {
        if self.nominated_pair.is_some() {
            return self.next_consent_at;
        }
        self.next_check_at
    }

    /// Pops the next queued outgoing STUN packet, if any.
    pub fn poll_transmit(&mut self) -> Option<IceTransmit> {
        self.outbound.pop_front()
    }

    /// Pops the next queued ICE event, if any.
    pub fn poll_event(&mut self) -> Option<IceEvent> {
        self.events.pop_front()
    }

    /// Advances connectivity check or consent freshness timers at `now`.
    pub fn handle_timeout(&mut self, now: Instant) {
        if let Some(nom_idx) = self.nominated_pair {
            if let Some(last) = self.last_consent_rx
                && now.saturating_duration_since(last) >= self.consent_timeout
            {
                self.events.push_back(IceEvent::ConsentExpired);
                self.next_consent_at = None;
                return;
            }
            if let Some(due) = self.next_consent_at
                && now >= due
            {
                self.queue_binding_request(nom_idx, false);
                self.next_consent_at = Some(now + self.consent_interval);
            }
            return;
        }

        let Some(due) = self.next_check_at else {
            return;
        };
        if now < due {
            return;
        }
        if let Some(idx) = self.next_pair_to_check() {
            self.queue_binding_request(idx, false);
            self.next_check_at = Some(now + self.check_interval);
        } else {
            self.next_check_at = None;
        }
    }

    /// Processes an incoming STUN message received from `remote` on `local`.
    pub fn handle_stun(
        &mut self,
        payload: &[u8],
        local: SocketAddr,
        remote: SocketAddr,
        now: Instant,
    ) -> Result<()> {
        StunMessage::verify_fingerprint(payload)?;
        let msg = StunMessage::decode(payload)?;
        match msg.class() {
            StunClass::Request => self.handle_binding_request(payload, &msg, local, remote, now),
            StunClass::SuccessResponse => self.handle_binding_response(payload, &msg, now),
            _ => Ok(()),
        }
    }

    fn handle_binding_request(
        &mut self,
        raw: &[u8],
        msg: &StunMessage,
        local: SocketAddr,
        remote: SocketAddr,
        now: Instant,
    ) -> Result<()> {
        StunMessage::verify_integrity(raw, self.local_pwd.as_bytes())?;
        let username = msg.username().ok_or_else(|| {
            RtcError::InvalidIce("missing USERNAME in binding request".to_owned())
        })?;
        let username_ok = match &self.remote_ufrag {
            Some(r_ufrag) => username == format!("{}:{r_ufrag}", self.local_ufrag),
            None => username.starts_with(&format!("{}:", self.local_ufrag)),
        };
        if !username_ok {
            return Err(RtcError::InvalidIce("USERNAME mismatch".to_owned()));
        }
        self.resolve_role_conflict(msg);

        let mut resp = StunMessage::binding_response(msg.transaction_id);
        resp.push_attr(StunAttribute::XorMappedAddress(remote));
        let encoded = resp.encode_with_integrity_and_fingerprint(self.local_pwd.as_bytes())?;
        self.outbound.push_back(IceTransmit {
            remote,
            local,
            payload: encoded,
        });

        let pair_idx = self.find_or_unfreeze_pair(local, remote);
        if msg.has_use_candidate()
            && self.role == IceRole::Controlled
            && let Some(idx) = pair_idx
        {
            self.nominate_pair(idx, now);
        }
        Ok(())
    }

    fn resolve_role_conflict(&mut self, msg: &StunMessage) {
        for attr in &msg.attributes {
            match (self.role, attr) {
                (IceRole::Controlling, StunAttribute::IceControlling(peer_tb))
                    if self.tie_breaker < *peer_tb =>
                {
                    self.role = IceRole::Controlled;
                    self.rebuild_pairs();
                    return;
                }
                (IceRole::Controlled, StunAttribute::IceControlled(peer_tb))
                    if self.tie_breaker < *peer_tb =>
                {
                    self.role = IceRole::Controlling;
                    self.rebuild_pairs();
                    return;
                }
                _ => {}
            }
        }
    }

    fn handle_binding_response(
        &mut self,
        raw: &[u8],
        msg: &StunMessage,
        now: Instant,
    ) -> Result<()> {
        let remote_pwd = self
            .remote_pwd
            .as_deref()
            .ok_or_else(|| RtcError::InvalidIce("missing remote ICE password".to_owned()))?;
        StunMessage::verify_integrity(raw, remote_pwd.as_bytes())?;

        let Some(pos) = self
            .in_flight
            .iter()
            .position(|c| c.tx_id == msg.transaction_id)
        else {
            return Ok(());
        };
        let Some(pending) = self.in_flight.remove(pos) else {
            return Ok(());
        };

        let Some(idx) = self.find_or_unfreeze_pair(pending.local, pending.remote) else {
            return Ok(());
        };
        if self.pairs[idx].pending_tx == Some(msg.transaction_id) {
            self.pairs[idx].pending_tx = None;
        }
        self.pairs[idx].state = CandidatePairState::Succeeded;
        self.last_consent_rx = Some(now);

        if self.nominated_pair == Some(idx) {
            self.next_consent_at = Some(now + self.consent_interval);
            return Ok(());
        }

        if self.role == IceRole::Controlling {
            if self.nominated_pair.is_none() {
                if pending.use_candidate {
                    self.nominate_pair(idx, now);
                } else {
                    // Defer local nomination until the USE-CANDIDATE check succeeds.
                    self.queue_binding_request(idx, true);
                }
            }
        } else {
            self.unfreeze_foundation(&self.pairs[idx].local.foundation.clone());
        }
        Ok(())
    }

    fn nominate_pair(&mut self, idx: usize, now: Instant) {
        if self.nominated_pair == Some(idx) {
            return;
        }
        self.pairs[idx].state = CandidatePairState::Succeeded;
        self.pairs[idx].nominated = true;
        self.nominated_pair = Some(idx);
        self.last_consent_rx = Some(now);
        self.next_consent_at = Some(now + self.consent_interval);
        let local = SocketAddr::new(self.pairs[idx].local.address, self.pairs[idx].local.port);
        let remote = SocketAddr::new(self.pairs[idx].remote.address, self.pairs[idx].remote.port);
        self.events
            .push_back(IceEvent::PairNominated { local, remote });
    }

    fn queue_binding_request(&mut self, idx: usize, use_candidate: bool) {
        let (Some(r_ufrag), Some(r_pwd)) = (self.remote_ufrag.clone(), self.remote_pwd.clone())
        else {
            return;
        };
        let tx_id = self.next_transaction_id();
        let mut req = StunMessage::binding_request(tx_id);
        req.push_attr(StunAttribute::Username(format!(
            "{r_ufrag}:{}",
            self.local_ufrag
        )));
        req.push_attr(StunAttribute::Priority(self.pairs[idx].local.priority));
        match self.role {
            IceRole::Controlling => req.push_attr(StunAttribute::IceControlling(self.tie_breaker)),
            IceRole::Controlled => req.push_attr(StunAttribute::IceControlled(self.tie_breaker)),
        }
        if use_candidate {
            req.push_attr(StunAttribute::UseCandidate);
        }
        let Ok(encoded) = req.encode_with_integrity_and_fingerprint(r_pwd.as_bytes()) else {
            return;
        };
        let local = SocketAddr::new(self.pairs[idx].local.address, self.pairs[idx].local.port);
        let remote = SocketAddr::new(self.pairs[idx].remote.address, self.pairs[idx].remote.port);

        if self.in_flight.len() >= MAX_IN_FLIGHT_CHECKS {
            self.in_flight.pop_front();
        }
        self.in_flight.push_back(PendingCheck {
            tx_id,
            local,
            remote,
            use_candidate,
        });
        self.pairs[idx].pending_tx = Some(tx_id);
        self.pairs[idx].checks_sent = self.pairs[idx].checks_sent.saturating_add(1);
        if self.pairs[idx].state != CandidatePairState::Succeeded {
            self.pairs[idx].state = CandidatePairState::InProgress;
        }
        self.outbound.push_back(IceTransmit {
            remote,
            local,
            payload: encoded,
        });
    }

    fn next_transaction_id(&mut self) -> [u8; 12] {
        let val = self.next_tx_counter;
        self.next_tx_counter = self.next_tx_counter.wrapping_add(1);
        let mut tx = [0u8; 12];
        tx[4..12].copy_from_slice(&val.to_be_bytes());
        tx
    }

    fn next_pair_to_check(&self) -> Option<usize> {
        self.pairs
            .iter()
            .position(|p| p.state == CandidatePairState::Waiting)
            .or_else(|| {
                self.pairs
                    .iter()
                    .position(|p| p.state == CandidatePairState::Frozen)
            })
            .or_else(|| {
                self.pairs
                    .iter()
                    .position(|p| p.state == CandidatePairState::InProgress && p.checks_sent < 7)
            })
    }

    fn find_or_unfreeze_pair(&mut self, local: SocketAddr, remote: SocketAddr) -> Option<usize> {
        self.pairs.iter().position(|p| {
            p.local.address == local.ip()
                && p.local.port == local.port()
                && p.remote.address == remote.ip()
                && p.remote.port == remote.port()
        })
    }

    fn unfreeze_foundation(&mut self, foundation: &str) {
        for pair in &mut self.pairs {
            if pair.state == CandidatePairState::Frozen && pair.local.foundation == foundation {
                pair.state = CandidatePairState::Waiting;
            }
        }
    }

    fn rebuild_pairs(&mut self) {
        let nominated_addrs = self.nominated_pair.and_then(|idx| {
            self.pairs.get(idx).map(|p| {
                (
                    SocketAddr::new(p.local.address, p.local.port),
                    SocketAddr::new(p.remote.address, p.remote.port),
                )
            })
        });
        let mut pairs = Vec::new();
        for local in &self.local_candidates {
            for remote in &self.remote_candidates {
                if local.component != remote.component
                    || local.address.is_ipv4() != remote.address.is_ipv4()
                {
                    continue;
                }
                let prio = match self.role {
                    IceRole::Controlling => pair_priority(local.priority, remote.priority),
                    IceRole::Controlled => pair_priority(remote.priority, local.priority),
                };
                let existing = self.pairs.iter().find(|p| {
                    p.local.address == local.address
                        && p.local.port == local.port
                        && p.remote.address == remote.address
                        && p.remote.port == remote.port
                });
                pairs.push(CandidatePair {
                    local: local.clone(),
                    remote: remote.clone(),
                    priority: prio,
                    state: existing.map_or(CandidatePairState::Frozen, |p| p.state),
                    nominated: existing.is_some_and(|p| p.nominated),
                    pending_tx: existing.and_then(|p| p.pending_tx),
                    checks_sent: existing.map_or(0, |p| p.checks_sent),
                });
            }
        }
        pairs.sort_by_key(|a| std::cmp::Reverse(a.priority));
        if pairs.iter().all(|p| p.state == CandidatePairState::Frozen)
            && let Some(first) = pairs.first_mut()
        {
            first.state = CandidatePairState::Waiting;
        }
        self.nominated_pair = nominated_addrs.and_then(|(loc, rem)| {
            pairs.iter().position(|p| {
                p.local.address == loc.ip()
                    && p.local.port == loc.port()
                    && p.remote.address == rem.ip()
                    && p.remote.port == rem.port()
            })
        });
        self.pairs = pairs;
    }
}
