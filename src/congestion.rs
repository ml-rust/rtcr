//! GCC-style delay-gradient and loss-based bandwidth estimator.

/// Delay-based overuse signal produced by the trendline detector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BandwidthState {
    /// Queuing delay is falling or low; estimator probes upward.
    Underusing,
    /// Delay is stable near zero; estimator increases cautiously.
    Normal,
    /// Delay is growing; estimator backs off.
    Overusing,
}

/// Snapshot of the current estimated send capacity.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BandwidthEstimate {
    /// Target sending bitrate in bits per second.
    pub target_bps: u64,
    /// Most recent observed packet loss ratio (`0.0..=1.0`).
    pub loss_ratio: f64,
    /// Current delay gradient in milliseconds per packet batch.
    pub delay_gradient_ms: f64,
    /// Delay overuse state.
    pub state: BandwidthState,
}

/// GCC-style congestion controller combining delay-gradient and loss signals.
#[derive(Debug, Clone)]
pub struct BandwidthEstimator {
    min_bps: u64,
    max_bps: u64,
    target_bps: u64,
    delay_gradient_ms: f64,
    loss_ratio: f64,
    state: BandwidthState,
    overuse_threshold_ms: f64,
}

impl BandwidthEstimator {
    /// Creates a new bandwidth estimator bounded to `[min_bps, max_bps]`.
    pub fn new(initial_bps: u64, min_bps: u64, max_bps: u64) -> Self {
        let clamped = initial_bps.clamp(min_bps, max_bps);
        Self {
            min_bps,
            max_bps,
            target_bps: clamped,
            delay_gradient_ms: 0.0,
            loss_ratio: 0.0,
            state: BandwidthState::Normal,
            overuse_threshold_ms: 5.0,
        }
    }

    /// Returns the current bandwidth estimate.
    pub fn estimate(&self) -> BandwidthEstimate {
        BandwidthEstimate {
            target_bps: self.target_bps,
            loss_ratio: self.loss_ratio,
            delay_gradient_ms: self.delay_gradient_ms,
            state: self.state,
        }
    }

    /// Feeds one transport-wide delay sample (inter-arrival delta minus send delta, in ms).
    pub fn on_delay_delta(&mut self, delta_ms: f64) -> BandwidthEstimate {
        if !delta_ms.is_finite() {
            return self.estimate();
        }
        self.delay_gradient_ms = self.delay_gradient_ms * 0.7 + delta_ms * 0.3;
        if self.delay_gradient_ms > self.overuse_threshold_ms {
            self.state = BandwidthState::Overusing;
            self.target_bps = ((self.target_bps as f64) * 0.85) as u64;
        } else if self.delay_gradient_ms < -1.0 {
            self.state = BandwidthState::Underusing;
            self.target_bps = ((self.target_bps as f64) * 1.08) as u64;
        } else {
            self.state = BandwidthState::Normal;
            self.target_bps = ((self.target_bps as f64) * 1.04) as u64;
        }
        self.target_bps = self.target_bps.clamp(self.min_bps, self.max_bps);
        self.estimate()
    }

    /// Feeds a loss observation (`0.0..=1.0`) from RTCP RR or TWCC feedback.
    pub fn on_loss_report(&mut self, loss_ratio: f64) -> BandwidthEstimate {
        let clamped = loss_ratio.clamp(0.0, 1.0);
        self.loss_ratio = clamped;
        if clamped > 0.10 {
            // RFC-style multiplicative decrease when loss exceeds 10%.
            let factor = 1.0 - 0.5 * clamped;
            self.target_bps = ((self.target_bps as f64) * factor) as u64;
        } else if clamped < 0.02 && self.state != BandwidthState::Overusing {
            self.target_bps = ((self.target_bps as f64) * 1.05) as u64;
        }
        self.target_bps = self.target_bps.clamp(self.min_bps, self.max_bps);
        self.estimate()
    }
}
