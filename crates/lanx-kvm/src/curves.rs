//! Stateful mouse acceleration curves (`linear`, `power`, `sigmoid`) with sub-pixel
//! remainder accumulators and scroll-wheel scaling.

use std::collections::HashMap;

use lanx_proto::{CurveMode, NodeId, SensitivityProfile};

/// Per-target sub-pixel remainder accumulator state.
#[derive(Clone, Copy, Debug, Default)]
struct RemainderState {
    rem_x: f64,
    rem_y: f64,
}

/// Output of transforming a single raw mouse delta through a sensitivity curve.
#[derive(Clone, Debug, PartialEq)]
pub struct MouseCurveOutput {
    pub curve_mode: CurveMode,
    pub speed_counts_per_ms: f64,
    pub applied_gain: f64,
    pub dx_out: i32,
    pub dy_out: i32,
    pub rem_x: f64,
    pub rem_y: f64,
}

/// Output of transforming a scroll delta through a sensitivity profile.
#[derive(Clone, Debug, PartialEq)]
pub struct ScrollCurveOutput {
    pub dx_out: i32,
    pub dy_out: i32,
    pub applied_gain_x: f64,
    pub applied_gain_y: f64,
}

/// Evaluates sensitivity curves and preserves fractional pixel remainders per target node.
#[derive(Debug, Default)]
pub struct CurveProcessor {
    remainders: HashMap<NodeId, RemainderState>,
}

impl CurveProcessor {
    pub fn new() -> Self {
        Self::default()
    }

    /// Resets accumulated sub-pixel remainders for a target (e.g. on screen leave or config reload).
    pub fn reset_target(&mut self, target: NodeId) {
        self.remainders.remove(&target);
    }

    /// Resets all target sub-pixel remainders.
    pub fn reset_all(&mut self) {
        self.remainders.clear();
    }

    /// Computes the scalar gain for a given speed (in counts/ms) under `profile`.
    pub fn compute_gain(profile: &SensitivityProfile, speed_counts_per_ms: f64) -> f64 {
        let speed = speed_counts_per_ms.max(0.0);
        let excess = (speed - profile.speed_threshold).max(0.0);

        let accel_mult = match profile.mode {
            CurveMode::Linear => 1.0,
            CurveMode::Power => {
                if excess <= 0.0 {
                    1.0
                } else {
                    (1.0 + profile.accel_factor * excess.powf(profile.accel_exponent))
                        .min(profile.max_multiplier)
                }
            }
            CurveMode::Sigmoid => {
                if excess <= 0.0 || profile.accel_factor <= 0.0 {
                    1.0
                } else {
                    // Smooth logistic curve mapping excess in [0, +inf) -> [1.0, max_multiplier].
                    let s = 2.0 / (1.0 + (-profile.accel_factor * excess).exp()) - 1.0;
                    1.0 + (profile.max_multiplier - 1.0) * s
                }
            }
        };

        let raw_gain = profile.base_gain * accel_mult;
        // Ensure gain stays positive and finite.
        if raw_gain.is_finite() && raw_gain > 0.0 {
            raw_gain
        } else {
            profile.base_gain.max(0.01)
        }
    }

    /// Applies the sensitivity curve and sub-pixel remainder accumulator for `target`.
    pub fn process_mouse_move(
        &mut self,
        target: NodeId,
        profile: &SensitivityProfile,
        dx_raw: i32,
        dy_raw: i32,
        dt_us: u64,
    ) -> MouseCurveOutput {
        let dt_ms = (dt_us.max(1) as f64) / 1000.0;
        let speed_counts_per_ms = ((dx_raw as f64).hypot(dy_raw as f64)) / dt_ms;
        let applied_gain = Self::compute_gain(profile, speed_counts_per_ms);

        let state = self.remainders.entry(target).or_default();
        let exact_x = (dx_raw as f64) * applied_gain + state.rem_x;
        let exact_y = (dy_raw as f64) * applied_gain + state.rem_y;

        let dx_out = exact_x.round() as i32;
        let dy_out = exact_y.round() as i32;

        state.rem_x = exact_x - (dx_out as f64);
        state.rem_y = exact_y - (dy_out as f64);

        MouseCurveOutput {
            curve_mode: profile.mode,
            speed_counts_per_ms,
            applied_gain,
            dx_out,
            dy_out,
            rem_x: state.rem_x,
            rem_y: state.rem_y,
        }
    }

    /// Applies scroll gains and optional vertical polarity inversion.
    pub fn process_scroll(
        profile: &SensitivityProfile,
        dx_raw: i32,
        dy_raw: i32,
    ) -> ScrollCurveOutput {
        let sign_y = if profile.invert_scroll_y { -1.0 } else { 1.0 };
        let dx_out = ((dx_raw as f64) * profile.scroll_gain_x).round() as i32;
        let dy_out = ((dy_raw as f64) * profile.scroll_gain_y * sign_y).round() as i32;

        ScrollCurveOutput {
            dx_out,
            dy_out,
            applied_gain_x: profile.scroll_gain_x,
            applied_gain_y: profile.scroll_gain_y * sign_y,
        }
    }
}

/// Converts a `CurveMode` into its lowercase protocol string.
pub fn curve_mode_str(mode: CurveMode) -> &'static str {
    match mode {
        CurveMode::Linear => "linear",
        CurveMode::Power => "power",
        CurveMode::Sigmoid => "sigmoid",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linear_curve_accumulates_subpixel_remainders() {
        let mut proc = CurveProcessor::new();
        let target = NodeId::new_random();
        let profile = SensitivityProfile {
            mode: CurveMode::Linear,
            base_gain: 0.4,
            ..Default::default()
        };

        // 5 steps of dx=1 at 0.4 gain -> exact sum = 2.0 pixels total
        let mut total_dx = 0;
        for _ in 0..5 {
            let out = proc.process_mouse_move(target, &profile, 1, 0, 1000);
            assert!((out.applied_gain - 0.4).abs() < 1e-9);
            total_dx += out.dx_out;
        }
        assert_eq!(total_dx, 2);
    }

    #[test]
    fn power_curve_accelerates_above_threshold_and_caps_at_max() {
        let profile = SensitivityProfile {
            mode: CurveMode::Power,
            base_gain: 1.0,
            accel_factor: 0.1,
            accel_exponent: 1.2,
            speed_threshold: 2.0,
            max_multiplier: 3.0,
            ..Default::default()
        };

        let slow = CurveProcessor::compute_gain(&profile, 1.0);
        assert!((slow - 1.0).abs() < 1e-9);

        let mid = CurveProcessor::compute_gain(&profile, 10.0);
        assert!(mid > 1.0 && mid < 3.0);

        let fast = CurveProcessor::compute_gain(&profile, 500.0);
        assert!((fast - 3.0).abs() < 1e-9);
    }

    #[test]
    fn sigmoid_curve_is_monotonic_and_bounded() {
        let profile = SensitivityProfile {
            mode: CurveMode::Sigmoid,
            base_gain: 1.2,
            accel_factor: 0.15,
            speed_threshold: 1.0,
            max_multiplier: 2.5,
            ..Default::default()
        };

        let g0 = CurveProcessor::compute_gain(&profile, 0.5);
        let g1 = CurveProcessor::compute_gain(&profile, 5.0);
        let g2 = CurveProcessor::compute_gain(&profile, 20.0);
        let g3 = CurveProcessor::compute_gain(&profile, 200.0);

        assert!((g0 - 1.2).abs() < 1e-9);
        assert!(g0 < g1 && g1 < g2 && g2 <= g3);
        assert!(g3 <= 1.2 * 2.5 + 1e-9);
    }

    #[test]
    fn scroll_inversion_and_gain() {
        let profile = SensitivityProfile {
            scroll_gain_x: 1.5,
            scroll_gain_y: 2.0,
            invert_scroll_y: true,
            ..Default::default()
        };
        let out = CurveProcessor::process_scroll(&profile, 2, 3);
        assert_eq!(out.dx_out, 3);
        assert_eq!(out.dy_out, -6);
    }
}
