//! §S12 translation: an anchor projected to this member's clock, in exact integers.
use super::anchor::Anchor;
use super::MAXIMUM_INTEGER;

/// The relation between this member's clock and the clock an anchor was stamped on (§S7):
/// `publisherClock ≈ localClock + offset_ms`, true within `error_ms`, measured `sample_age_ms`
/// ago on this clock. Signed 64-bit, as §S12 takes them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ClockOffset {
    /// `publisherClock − localClock`, ms.
    pub offset_ms: i64,
    /// The offset's error bound, ms (`ceil(rtt / 2)`).
    pub error_ms: i64,
    /// Time since the sample the offset came from, on this member's clock, ms.
    pub sample_age_ms: i64,
}
impl ClockOffset {
    /// An anchor this member stamped itself: no offset, no error.
    pub const LOCAL: ClockOffset = ClockOffset {
        offset_ms: 0,
        error_ms: 0,
        sample_age_ms: 0,
    };
}

/// Where an anchor puts playback now, and what that rests on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Projection {
    /// The position to start from now.
    pub position_ms: u64,
    /// `now + offset − at`, clamped to ±(2^53 − 1); may be negative.
    pub age_ms: i64,
    /// The time projected forward: 0 when paused, else `age_ms` clamped to 0 … the limit.
    pub elapsed_ms: u64,
    /// Playing and older than the limit: the projection stopped there.
    pub capped: bool,
    /// How far `position_ms` can be from the publisher's own projection now (0 when paused).
    pub error_bound_ms: u64,
}

/// The default longest projection (§S12 `limit`): 60,000 ms plus `holderTimeoutMs`.
pub fn default_maximum_projection_ms(holder_timeout_ms: u64) -> u64 {
    60_000u64.saturating_add(holder_timeout_ms).min(MAXIMUM_INTEGER)
}

fn clamp(v: i128, lo: i128, hi: i128) -> i128 {
    v.max(lo).min(hi)
}
fn ceil_div(a: i128, b: i128) -> i128 {
    // `a` is never negative here.
    (a + b - 1) / b
}
/// A value already clamped to 0 … 2^53 − 1 as `u64`.
fn small(v: i128) -> u64 {
    u64::try_from(clamp(v, 0, i128::from(MAXIMUM_INTEGER))).unwrap_or(0)
}

impl Anchor {
    /// §S12's projection. Before anything else `now_ms`, the error, the sample age and
    /// `maximum_projection_ms` are clamped to 0 … 2^53 − 1 and the offset to ±(2^53 − 1); then
    /// `age = now + offset − at` (clamped to ±(2^53 − 1)); a paused anchor gives its position with
    /// `elapsed` 0 and bound 0; a playing one gives `position + floor(rate × elapsed / 1000)`,
    /// saturating, with `elapsed = clamp(age, 0, limit)`, `capped = age > limit`, and the bound
    /// `ceil(rate × (error + ceil(2 × sampleAge / 1999)) / 1000)`, saturating. Every product is
    /// formed exactly (in 128 bits).
    pub fn projected(&self, now_ms: i64, clock: ClockOffset, maximum_projection_ms: i64) -> Projection {
        let max = i128::from(MAXIMUM_INTEGER);
        let now = clamp(i128::from(now_ms), 0, max);
        let offset = clamp(i128::from(clock.offset_ms), -max, max);
        let age = clamp(now + offset - i128::from(self.at()), -max, max);
        // Within ±(2^53 − 1), so it fits.
        let age_ms = i64::try_from(age).unwrap_or(0);
        if !self.playing() {
            return Projection {
                position_ms: self.position_ms(),
                age_ms,
                elapsed_ms: 0,
                capped: false,
                error_bound_ms: 0,
            };
        }
        let limit = clamp(i128::from(maximum_projection_ms), 0, max);
        let elapsed = clamp(age, 0, limit);
        let rate = i128::from(self.rate_permille());
        let position = i128::from(self.position_ms()) + rate * elapsed / 1_000;
        let drift = ceil_div(2 * clamp(i128::from(clock.sample_age_ms), 0, max), 1_999);
        let error = clamp(i128::from(clock.error_ms), 0, max) + drift;
        let bound = ceil_div(rate * error, 1_000);
        Projection {
            position_ms: small(position),
            age_ms,
            elapsed_ms: small(elapsed),
            capped: age > limit,
            error_bound_ms: small(bound),
        }
    }

    /// The same trajectory re-stamped on this member's clock at `now_ms` (§S12 "re-stamped"):
    /// the projected position, the same rate and `playing`, `at = now_ms`.
    pub fn restamped(&self, now_ms: u64, clock: ClockOffset, maximum_projection_ms: u64) -> Anchor {
        let p = self.projected(wide(now_ms), clock, wide(maximum_projection_ms));
        self.at_position(p.position_ms, now_ms)
    }
    /// This anchor stopped at `now_ms` on its own clock: its projected position,
    /// `playing: false`, `at = now_ms`.
    pub fn paused(&self, now_ms: u64, maximum_projection_ms: u64) -> Anchor {
        self.restamped(now_ms, ClockOffset::LOCAL, maximum_projection_ms)
            .with_playing(false)
    }
}

/// A clock reading as a signed value (saturating).
pub(crate) fn wide(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}
