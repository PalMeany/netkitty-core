use core::cmp::Ordering;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Hybrid logical clock value. Compares by `wall_ms`, then `counter`, then `device` as a
/// string, so two different writers can never tie.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hlc {
    pub wall_ms: u64,
    pub counter: u64,
    pub device: String,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl Hlc {
    pub fn new(wall_ms: u64, counter: u64, device: impl Into<String>) -> Self {
        Self {
            wall_ms,
            counter,
            device: device.into(),
            extra: Map::new(),
        }
    }
}

impl Ord for Hlc {
    fn cmp(&self, other: &Self) -> Ordering {
        self.wall_ms
            .cmp(&other.wall_ms)
            .then(self.counter.cmp(&other.counter))
            .then_with(|| self.device.cmp(&other.device))
    }
}

impl PartialOrd for Hlc {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// The device's clock state. `last` is the highest HLC the device has seen, including
/// items received from others, which keeps ordering correct when device clocks disagree.
#[derive(Debug, Clone)]
pub struct HlcClock {
    device: String,
    last: Option<Hlc>,
}

impl HlcClock {
    pub fn new(device: impl Into<String>) -> Self {
        Self {
            device: device.into(),
            last: None,
        }
    }

    pub fn device(&self) -> &str {
        &self.device
    }

    pub fn last(&self) -> Option<&Hlc> {
        self.last.as_ref()
    }

    /// Records an HLC seen on any item.
    pub fn observe(&mut self, seen: &Hlc) {
        if self.last.as_ref().is_none_or(|last| seen > last) {
            self.last = Some(seen.clone());
        }
    }

    /// Stamps a local write: `wall_ms = max(now, last.wall_ms)`, and `counter` is
    /// `last.counter + 1` when the wall clock did not advance, otherwise `0`.
    pub fn tick(&mut self, now_ms: u64) -> Hlc {
        let (wall_ms, counter) = match &self.last {
            Some(last) if now_ms <= last.wall_ms => (last.wall_ms, last.counter.saturating_add(1)),
            _ => (now_ms, 0),
        };
        let next = Hlc::new(wall_ms, counter, self.device.clone());
        self.last = Some(next.clone());
        next
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn orders_by_wall_then_counter_then_device() {
        let base = Hlc::new(100, 5, "b");
        assert!(Hlc::new(101, 0, "a") > base);
        assert!(Hlc::new(100, 6, "a") > base);
        assert!(Hlc::new(100, 5, "c") > base);
        assert!(Hlc::new(100, 5, "a") < base);
        assert_eq!(Hlc::new(100, 5, "b"), base);
    }

    #[test]
    fn tick_follows_the_spec_formula() {
        let mut clock = HlcClock::new("d");
        assert_eq!(clock.tick(100), Hlc::new(100, 0, "d"));
        // Same millisecond: the counter advances.
        assert_eq!(clock.tick(100), Hlc::new(100, 1, "d"));
        // Wall clock moved forward: the counter resets.
        assert_eq!(clock.tick(150), Hlc::new(150, 0, "d"));
        // Wall clock went backwards: wall_ms holds and the counter advances.
        assert_eq!(clock.tick(120), Hlc::new(150, 1, "d"));
    }

    #[test]
    fn observing_a_remote_clock_keeps_writes_ahead_of_it() {
        let mut clock = HlcClock::new("slow");
        clock.tick(100);
        let remote = Hlc::new(5_000, 7, "fast");
        clock.observe(&remote);
        let next = clock.tick(101);
        assert_eq!(next, Hlc::new(5_000, 8, "slow"));
        assert!(next > remote);
    }

    #[test]
    fn observing_an_older_clock_changes_nothing() {
        let mut clock = HlcClock::new("d");
        clock.observe(&Hlc::new(100, 3, "x"));
        clock.observe(&Hlc::new(90, 9, "y"));
        assert_eq!(clock.last(), Some(&Hlc::new(100, 3, "x")));
    }

    #[test]
    fn unknown_fields_survive_a_round_trip() {
        let json = r#"{"wall_ms":1,"counter":2,"device":"d","future":{"a":1}}"#;
        let hlc: Hlc = serde_json::from_str(json).unwrap();
        assert_eq!(serde_json::to_string(&hlc).unwrap(), json);
    }
}
