//! Detection engine: rule-based detectors that read from flow::SlidingWindowCounters
//! and emit Alerts. Add one module per attack pattern.

pub mod port_scan;
pub mod syn_flood;
// pub mod icmp_flood;   // Phase 3 stretch goal
// pub mod slowloris;    // Phase 3 stretch goal, only if time allows
pub mod arp_spoof; // Phase 3 backlog, priority 6 — see capstone-plan.md
pub mod cooldown; // repeat-alert suppression, applied to every detector's output
pub mod dhcp_starvation; // Phase 3 backlog, priority 8 — see capstone-plan.md
pub mod dns_tunneling; // Phase 3 backlog, priority 7 — see capstone-plan.md
pub mod ml_classifier; // week 11: per-connection ML classifier (AI component)
pub mod model; // ML model file format, shared with the `train` binary

#[cfg(test)]
mod test_utils;

use std::net::IpAddr;

#[derive(Debug, Clone, serde::Serialize)]
pub struct Alert {
    pub kind: AlertKind,
    pub target: IpAddr,
    pub detected_at_micros: i64,
    pub detail: String,
}

#[derive(PartialEq, Eq, Hash, Debug, Clone, Copy, serde::Serialize)]
pub enum AlertKind {
    SynFlood,
    PortScan,
    IcmpFlood,
    MlFlagged,
    ArpSpoof,
    DnsTunneling,
    DhcpStarvation,
}

/// Thresholds are config-driven (see config/thresholds.toml) rather than
/// hardcoded, so they can be tuned during Phase 4 evaluation without
/// recompiling.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct DetectorConfig {
    pub window_secs: u64,
    pub syn_without_ack_threshold: u64,
    pub distinct_ports_threshold: u64,
    /// Not a detector threshold — how often `cli`'s flow-table dump prints.
    /// Reusing this struct/file for it anyway rather than inventing a
    /// second config just for one value.
    pub dump_interval_secs: u64,
    /// Minimum time between repeat alerts of the same kind for the same
    /// target (see `cooldown`). Defaulted so config files written before
    /// this setting existed still load.
    #[serde(default = "default_alert_cooldown_secs")]
    pub alert_cooldown_secs: u64,
}

fn default_alert_cooldown_secs() -> u64 {
    60
}
