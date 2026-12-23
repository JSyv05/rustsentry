//! Suppresses repeat alerts. Detectors re-evaluate their whole window on
//! every tick, so a source that stays over a threshold would otherwise be
//! re-alerted every few seconds for as long as the attack lasts. Applied
//! once to every detector's output, so all detectors behave the same.

use crate::{Alert, AlertKind};
use parser::MICROS_PER_SEC;
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::net::IpAddr;

pub struct AlertCooldown {
    cooldown_micros: i64,
    /// When each (kind, target) last had an alert let through. Only holds
    /// entries still inside their cooldown, so it's bounded by the number
    /// of sources currently alerting.
    last_emitted: HashMap<(AlertKind, IpAddr), i64>,
}

impl AlertCooldown {
    pub fn new(cooldown_secs: u64) -> Self {
        Self {
            cooldown_micros: cooldown_secs as i64 * MICROS_PER_SEC,
            last_emitted: HashMap::new(),
        }
    }

    /// Passes an alert only if the same kind hasn't been let through for
    /// the same target within the cooldown. Two different kinds for one
    /// target (e.g. a port scan and a SYN flood) are independent.
    /// `now_micros` is the pipeline's clock: packet time during replay,
    /// wall-clock time when live.
    pub fn filter(&mut self, alerts: Vec<Alert>, now_micros: i64) -> Vec<Alert> {
        // Anything a full cooldown old can no longer suppress anything.
        let cooldown = self.cooldown_micros;
        self.last_emitted
            .retain(|_, last| now_micros - *last < cooldown);

        alerts
            .into_iter()
            .filter(
                |alert| match self.last_emitted.entry((alert.kind, alert.target)) {
                    Entry::Occupied(_) => false,
                    Entry::Vacant(slot) => {
                        slot.insert(now_micros);
                        true
                    }
                },
            )
            .collect()
    }

    /// Number of (kind, target) pairs currently being suppressed.
    pub fn tracked(&self) -> usize {
        self.last_emitted.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    const COOLDOWN_SECS: u64 = 60;
    const SEC: i64 = MICROS_PER_SEC;

    fn alert(kind: AlertKind, last_octet: u8) -> Alert {
        Alert {
            kind,
            target: IpAddr::V4(Ipv4Addr::new(10, 0, 0, last_octet)),
            detected_at_micros: 0,
            detail: String::new(),
        }
    }

    #[test]
    fn repeat_within_cooldown_is_suppressed() {
        let mut cooldown = AlertCooldown::new(COOLDOWN_SECS);

        assert_eq!(
            cooldown
                .filter(vec![alert(AlertKind::PortScan, 1)], 0)
                .len(),
            1
        );
        // Every 5 s tick for the next minute: all suppressed.
        for tick in 1..12 {
            let passed = cooldown.filter(vec![alert(AlertKind::PortScan, 1)], tick * 5 * SEC);
            assert!(passed.is_empty(), "tick {tick} should be suppressed");
        }
    }

    #[test]
    fn repeat_after_cooldown_passes_again() {
        let mut cooldown = AlertCooldown::new(COOLDOWN_SECS);
        cooldown.filter(vec![alert(AlertKind::SynFlood, 1)], 0);

        let just_before = cooldown.filter(vec![alert(AlertKind::SynFlood, 1)], 60 * SEC - 1);
        assert!(just_before.is_empty());

        let at_cooldown = cooldown.filter(vec![alert(AlertKind::SynFlood, 1)], 60 * SEC);
        assert_eq!(at_cooldown.len(), 1, "exactly one cooldown later passes");
    }

    #[test]
    fn different_kinds_and_targets_are_independent() {
        let mut cooldown = AlertCooldown::new(COOLDOWN_SECS);
        cooldown.filter(vec![alert(AlertKind::PortScan, 1)], 0);

        let passed = cooldown.filter(
            vec![
                alert(AlertKind::PortScan, 1), // same kind, same target: suppressed
                alert(AlertKind::SynFlood, 1), // other kind, same target
                alert(AlertKind::PortScan, 2), // same kind, other target
            ],
            5 * SEC,
        );

        assert_eq!(passed.len(), 2);
        assert!(matches!(passed[0].kind, AlertKind::SynFlood));
        assert!(matches!(passed[1].kind, AlertKind::PortScan));
        assert_eq!(passed[1].target, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
    }

    #[test]
    fn duplicates_within_one_batch_pass_once() {
        let mut cooldown = AlertCooldown::new(COOLDOWN_SECS);
        let passed = cooldown.filter(
            vec![
                alert(AlertKind::MlFlagged, 1),
                alert(AlertKind::MlFlagged, 1),
            ],
            0,
        );
        assert_eq!(passed.len(), 1);
    }

    #[test]
    fn expired_entries_are_removed() {
        let mut cooldown = AlertCooldown::new(COOLDOWN_SECS);
        cooldown.filter(
            vec![alert(AlertKind::PortScan, 1), alert(AlertKind::PortScan, 2)],
            0,
        );
        assert_eq!(cooldown.tracked(), 2);

        cooldown.filter(Vec::new(), 60 * SEC);
        assert_eq!(cooldown.tracked(), 0);
    }
}
