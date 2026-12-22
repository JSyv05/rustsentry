//! Connection-level flow table for ML feature extraction (week 9 in the
//! capstone plan; see DECISIONS.md, 12/22/2026).
//!
//! Separate from `SlidingWindowCounters` on purpose: the rule-based
//! detectors want host-level aggregation, while the ML classifier is
//! trained on CICIDS2017, whose rows are CICFlowMeter's bidirectional
//! per-connection flows. This table follows CICFlowMeter's model:
//!
//! - Keyed on the 5-tuple, normalized so both directions of a connection
//!   share one entry. "Forward" is the direction of the first packet seen.
//! - Connections *finish* (TCP RST, FIN in both directions, flow timeout,
//!   idle timeout) and are handed out via `drain_finished`, rather than
//!   sliding through a window.
//! - Lengths are payload bytes *plus Ethernet padding*, as CICFlowMeter
//!   counts them, and times are microseconds, matching the dataset's units.
//!
//! Deliberate deviations from CICFlowMeter, both for bounded memory under
//! floods (a source-port-randomized SYN flood creates one connection per
//! packet): an idle timeout finishes quiet connections early, and a hard
//! cap evicts the least-recently-seen connection when the table is full.

use parser::{MICROS_PER_SEC, PacketSummary, Protocol};
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

/// One side of a connection. Protocols without ports (ICMP, etc.) use port
/// 0, as CICFlowMeter does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Endpoint {
    pub ip: IpAddr,
    pub port: u16,
}

/// Normalized 5-tuple: `lo` is always the smaller endpoint, so A->B and
/// B->A packets produce the same key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ConnectionKey {
    pub lo: Endpoint,
    pub hi: Endpoint,
    pub protocol: Protocol,
}

impl ConnectionKey {
    /// Returns the normalized key plus the packet's source endpoint, which
    /// is what decides whether the packet travels forward or backward.
    pub fn from_packet(packet: &PacketSummary) -> (Self, Endpoint) {
        let src = Endpoint {
            ip: packet.src_ip,
            port: packet.src_port.unwrap_or(0),
        };
        let dst = Endpoint {
            ip: packet.dst_ip,
            port: packet.dst_port.unwrap_or(0),
        };
        let (lo, hi) = if src <= dst { (src, dst) } else { (dst, src) };
        let key = ConnectionKey {
            lo,
            hi,
            protocol: packet.protocol,
        };
        (key, src)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FinishReason {
    Rst,
    Fin,
    FlowTimeout,
    IdleTimeout,
    CapacityEvicted,
    EndOfCapture,
}

/// Feature vector for one finished connection. Each field is named after
/// the CICIDS2017 column it reproduces. Everything is `f64` because that's
/// what the classifier consumes, counts included.
#[derive(Debug, Clone, PartialEq)]
pub struct ConnectionFeatures {
    pub destination_port: f64,
    pub flow_duration: f64,
    pub total_fwd_packets: f64,
    pub total_bwd_packets: f64,
    pub total_length_fwd_packets: f64,
    pub total_length_bwd_packets: f64,
    pub fwd_packet_length_max: f64,
    pub fwd_packet_length_min: f64,
    pub fwd_packet_length_mean: f64,
    pub fwd_packet_length_std: f64,
    pub bwd_packet_length_max: f64,
    pub bwd_packet_length_min: f64,
    pub bwd_packet_length_mean: f64,
    pub bwd_packet_length_std: f64,
    /// CICFlowMeter reports `Infinity`/`NaN` for zero-duration flows; this
    /// reports 0. Training-data cleaning must apply the same rule.
    pub flow_bytes_per_sec: f64,
    pub flow_packets_per_sec: f64,
    pub flow_iat_mean: f64,
    pub flow_iat_std: f64,
    pub flow_iat_max: f64,
    pub flow_iat_min: f64,
    pub fwd_iat_total: f64,
    pub fwd_iat_mean: f64,
    pub fwd_iat_std: f64,
    pub fwd_iat_max: f64,
    pub fwd_iat_min: f64,
    pub bwd_iat_total: f64,
    pub bwd_iat_mean: f64,
    pub bwd_iat_std: f64,
    pub bwd_iat_max: f64,
    pub bwd_iat_min: f64,
    pub fwd_packets_per_sec: f64,
    pub bwd_packets_per_sec: f64,
    /// The five overall packet-length fields and `average_packet_size`
    /// count the first packet twice, reproducing CICFlowMeter. The
    /// forward/backward length fields are unaffected.
    pub min_packet_length: f64,
    pub max_packet_length: f64,
    pub packet_length_mean: f64,
    pub packet_length_std: f64,
    pub packet_length_variance: f64,
    pub fin_flag_count: f64,
    pub syn_flag_count: f64,
    pub rst_flag_count: f64,
    pub ack_flag_count: f64,
    pub down_up_ratio: f64,
    pub average_packet_size: f64,
}

/// Features the ML model is trained on, in the order it expects them: all
/// of `ConnectionFeatures` except the four flag counts, which CICIDS2017
/// records incorrectly (see DECISIONS.md). The training binary selects CSV
/// columns by these names and stores the list it used in the model file,
/// so training and inference can't silently disagree on order.
pub const MODEL_FEATURES: [&str; 39] = [
    "destination_port",
    "flow_duration",
    "total_fwd_packets",
    "total_bwd_packets",
    "total_length_fwd_packets",
    "total_length_bwd_packets",
    "fwd_packet_length_max",
    "fwd_packet_length_min",
    "fwd_packet_length_mean",
    "fwd_packet_length_std",
    "bwd_packet_length_max",
    "bwd_packet_length_min",
    "bwd_packet_length_mean",
    "bwd_packet_length_std",
    "flow_bytes_per_sec",
    "flow_packets_per_sec",
    "flow_iat_mean",
    "flow_iat_std",
    "flow_iat_max",
    "flow_iat_min",
    "fwd_iat_total",
    "fwd_iat_mean",
    "fwd_iat_std",
    "fwd_iat_max",
    "fwd_iat_min",
    "bwd_iat_total",
    "bwd_iat_mean",
    "bwd_iat_std",
    "bwd_iat_max",
    "bwd_iat_min",
    "fwd_packets_per_sec",
    "bwd_packets_per_sec",
    "min_packet_length",
    "max_packet_length",
    "packet_length_mean",
    "packet_length_std",
    "packet_length_variance",
    "down_up_ratio",
    "average_packet_size",
];

impl ConnectionFeatures {
    /// Looks a feature up by its field name (also its column name in the
    /// cleaned training CSV). The single place names map to fields.
    pub fn value(&self, name: &str) -> Option<f64> {
        Some(match name {
            "destination_port" => self.destination_port,
            "flow_duration" => self.flow_duration,
            "total_fwd_packets" => self.total_fwd_packets,
            "total_bwd_packets" => self.total_bwd_packets,
            "total_length_fwd_packets" => self.total_length_fwd_packets,
            "total_length_bwd_packets" => self.total_length_bwd_packets,
            "fwd_packet_length_max" => self.fwd_packet_length_max,
            "fwd_packet_length_min" => self.fwd_packet_length_min,
            "fwd_packet_length_mean" => self.fwd_packet_length_mean,
            "fwd_packet_length_std" => self.fwd_packet_length_std,
            "bwd_packet_length_max" => self.bwd_packet_length_max,
            "bwd_packet_length_min" => self.bwd_packet_length_min,
            "bwd_packet_length_mean" => self.bwd_packet_length_mean,
            "bwd_packet_length_std" => self.bwd_packet_length_std,
            "flow_bytes_per_sec" => self.flow_bytes_per_sec,
            "flow_packets_per_sec" => self.flow_packets_per_sec,
            "flow_iat_mean" => self.flow_iat_mean,
            "flow_iat_std" => self.flow_iat_std,
            "flow_iat_max" => self.flow_iat_max,
            "flow_iat_min" => self.flow_iat_min,
            "fwd_iat_total" => self.fwd_iat_total,
            "fwd_iat_mean" => self.fwd_iat_mean,
            "fwd_iat_std" => self.fwd_iat_std,
            "fwd_iat_max" => self.fwd_iat_max,
            "fwd_iat_min" => self.fwd_iat_min,
            "bwd_iat_total" => self.bwd_iat_total,
            "bwd_iat_mean" => self.bwd_iat_mean,
            "bwd_iat_std" => self.bwd_iat_std,
            "bwd_iat_max" => self.bwd_iat_max,
            "bwd_iat_min" => self.bwd_iat_min,
            "fwd_packets_per_sec" => self.fwd_packets_per_sec,
            "bwd_packets_per_sec" => self.bwd_packets_per_sec,
            "min_packet_length" => self.min_packet_length,
            "max_packet_length" => self.max_packet_length,
            "packet_length_mean" => self.packet_length_mean,
            "packet_length_std" => self.packet_length_std,
            "packet_length_variance" => self.packet_length_variance,
            "fin_flag_count" => self.fin_flag_count,
            "syn_flag_count" => self.syn_flag_count,
            "rst_flag_count" => self.rst_flag_count,
            "ack_flag_count" => self.ack_flag_count,
            "down_up_ratio" => self.down_up_ratio,
            "average_packet_size" => self.average_packet_size,
            _ => return None,
        })
    }
}

pub struct FinishedConnection {
    pub key: ConnectionKey,
    pub initiator: Endpoint,
    pub reason: FinishReason,
    pub features: ConnectionFeatures,
}

/// Count/mean/variance/min/max in constant memory (Welford's algorithm),
/// so a connection never has to store its individual packet values.
#[derive(Debug, Clone, Copy, Default)]
struct RunningStats {
    count: u64,
    sum: f64,
    mean: f64,
    m2: f64,
    min: f64,
    max: f64,
}

impl RunningStats {
    fn push(&mut self, x: f64) {
        self.count += 1;
        if self.count == 1 {
            self.min = x;
            self.max = x;
        } else {
            self.min = self.min.min(x);
            self.max = self.max.max(x);
        }
        self.sum += x;
        let delta = x - self.mean;
        self.mean += delta / self.count as f64;
        self.m2 += delta * (x - self.mean);
    }

    /// Sample variance (n - 1), matching the statistics library
    /// CICFlowMeter uses. 0 with fewer than two values.
    fn variance(&self) -> f64 {
        if self.count < 2 {
            0.0
        } else {
            self.m2 / (self.count - 1) as f64
        }
    }

    fn std(&self) -> f64 {
        self.variance().sqrt()
    }
}

/// LRU position: (last-seen timestamp, insertion sequence). The sequence
/// number breaks ties between connections seen in the same microsecond.
type LruSlot = (i64, u64);

struct ConnectionState {
    initiator: Endpoint,
    first_seen_micros: i64,
    last_seen_micros: i64,
    last_fwd_micros: Option<i64>,
    last_bwd_micros: Option<i64>,
    fwd_len: RunningStats,
    bwd_len: RunningStats,
    all_len: RunningStats,
    flow_iat: RunningStats,
    fwd_iat: RunningStats,
    bwd_iat: RunningStats,
    fin_count: u64,
    syn_count: u64,
    rst_count: u64,
    ack_count: u64,
    fin_fwd: bool,
    fin_bwd: bool,
    lru_slot: Option<LruSlot>,
}

impl ConnectionState {
    fn new(initiator: Endpoint, now_micros: i64) -> Self {
        Self {
            initiator,
            first_seen_micros: now_micros,
            last_seen_micros: now_micros,
            last_fwd_micros: None,
            last_bwd_micros: None,
            fwd_len: RunningStats::default(),
            bwd_len: RunningStats::default(),
            all_len: RunningStats::default(),
            flow_iat: RunningStats::default(),
            fwd_iat: RunningStats::default(),
            bwd_iat: RunningStats::default(),
            fin_count: 0,
            syn_count: 0,
            rst_count: 0,
            ack_count: 0,
            fin_fwd: false,
            fin_bwd: false,
            lru_slot: None,
        }
    }

    fn observe(&mut self, packet: &PacketSummary, src: Endpoint) {
        let now = packet.timestamp_micros;
        // Padding included to match CICFlowMeter (see DECISIONS.md).
        let len = (packet.payload_len + packet.eth_padding) as f64;
        let forward = src == self.initiator;

        if self.all_len.count == 0 {
            // CICFlowMeter adds a flow's first packet to its overall length
            // statistics twice. Reproduced so the overall packet-length
            // features match the training data (see DECISIONS.md).
            self.all_len.push(len);
        } else {
            self.flow_iat
                .push((now - self.last_seen_micros).max(0) as f64);
        }
        self.all_len.push(len);
        self.last_seen_micros = now;

        let (lens, iat, last) = if forward {
            (
                &mut self.fwd_len,
                &mut self.fwd_iat,
                &mut self.last_fwd_micros,
            )
        } else {
            (
                &mut self.bwd_len,
                &mut self.bwd_iat,
                &mut self.last_bwd_micros,
            )
        };
        if let Some(prev) = *last {
            iat.push((now - prev).max(0) as f64);
        }
        *last = Some(now);
        lens.push(len);

        let flags = packet.tcp_flags.unwrap_or_default();
        if flags.fin {
            self.fin_count += 1;
            if forward {
                self.fin_fwd = true;
            } else {
                self.fin_bwd = true;
            }
        }
        if flags.syn {
            self.syn_count += 1;
        }
        if flags.rst {
            self.rst_count += 1;
        }
        if flags.ack {
            self.ack_count += 1;
        }
    }

    fn features(&self, destination_port: u16) -> ConnectionFeatures {
        let duration = (self.last_seen_micros - self.first_seen_micros) as f64;
        let per_sec = |n: f64| {
            if duration > 0.0 {
                n / (duration / MICROS_PER_SEC as f64)
            } else {
                0.0
            }
        };
        let fwd_packets = self.fwd_len.count;
        let bwd_packets = self.bwd_len.count;
        // Real totals. `all_len` includes the duplicated first packet, so
        // only the features CICFlowMeter computes from it may use it.
        let packets = fwd_packets + bwd_packets;
        let bytes = self.fwd_len.sum + self.bwd_len.sum;

        ConnectionFeatures {
            destination_port: destination_port as f64,
            flow_duration: duration,
            total_fwd_packets: fwd_packets as f64,
            total_bwd_packets: bwd_packets as f64,
            total_length_fwd_packets: self.fwd_len.sum,
            total_length_bwd_packets: self.bwd_len.sum,
            fwd_packet_length_max: self.fwd_len.max,
            fwd_packet_length_min: self.fwd_len.min,
            fwd_packet_length_mean: self.fwd_len.mean,
            fwd_packet_length_std: self.fwd_len.std(),
            bwd_packet_length_max: self.bwd_len.max,
            bwd_packet_length_min: self.bwd_len.min,
            bwd_packet_length_mean: self.bwd_len.mean,
            bwd_packet_length_std: self.bwd_len.std(),
            flow_bytes_per_sec: per_sec(bytes),
            flow_packets_per_sec: per_sec(packets as f64),
            flow_iat_mean: self.flow_iat.mean,
            flow_iat_std: self.flow_iat.std(),
            flow_iat_max: self.flow_iat.max,
            flow_iat_min: self.flow_iat.min,
            fwd_iat_total: self.fwd_iat.sum,
            fwd_iat_mean: self.fwd_iat.mean,
            fwd_iat_std: self.fwd_iat.std(),
            fwd_iat_max: self.fwd_iat.max,
            fwd_iat_min: self.fwd_iat.min,
            bwd_iat_total: self.bwd_iat.sum,
            bwd_iat_mean: self.bwd_iat.mean,
            bwd_iat_std: self.bwd_iat.std(),
            bwd_iat_max: self.bwd_iat.max,
            bwd_iat_min: self.bwd_iat.min,
            fwd_packets_per_sec: per_sec(fwd_packets as f64),
            bwd_packets_per_sec: per_sec(bwd_packets as f64),
            min_packet_length: self.all_len.min,
            max_packet_length: self.all_len.max,
            packet_length_mean: self.all_len.mean,
            packet_length_std: self.all_len.std(),
            packet_length_variance: self.all_len.variance(),
            fin_flag_count: self.fin_count as f64,
            syn_flag_count: self.syn_count as f64,
            rst_flag_count: self.rst_count as f64,
            ack_flag_count: self.ack_count as f64,
            // Integer division, as CICFlowMeter computes it.
            down_up_ratio: bwd_packets.checked_div(fwd_packets).unwrap_or(0) as f64,
            // CICFlowMeter divides the duplicate-inflated sum by the real
            // packet count, so this differs from packet_length_mean.
            average_packet_size: self.all_len.sum / packets.max(1) as f64,
        }
    }
}

pub struct ConnectionTable {
    flow_timeout_micros: i64,
    idle_timeout_micros: i64,
    max_connections: usize,
    connections: HashMap<ConnectionKey, ConnectionState>,
    /// Connections ordered by last activity, oldest first. Kept in sync
    /// with `connections` so idle expiry and capacity eviction never have
    /// to scan the whole table, and so its size is bounded by the table's.
    lru: BTreeMap<LruSlot, ConnectionKey>,
    next_seq: u64,
    finished: Vec<FinishedConnection>,
}

impl ConnectionTable {
    pub fn new(flow_timeout_secs: u64, idle_timeout_secs: u64, max_connections: usize) -> Self {
        Self {
            flow_timeout_micros: flow_timeout_secs as i64 * MICROS_PER_SEC,
            idle_timeout_micros: idle_timeout_secs as i64 * MICROS_PER_SEC,
            max_connections,
            connections: HashMap::new(),
            lru: BTreeMap::new(),
            next_seq: 0,
            finished: Vec::new(),
        }
    }

    pub fn active_count(&self) -> usize {
        self.connections.len()
    }

    pub fn record(&mut self, packet: &PacketSummary) {
        let (key, src) = ConnectionKey::from_packet(packet);
        let now = packet.timestamp_micros;

        // Expiry is normally handled by `expire_idle` on each tick, but a
        // packet can arrive for a connection that should already have
        // ended. Finish the old one first so this packet starts a new one,
        // as CICFlowMeter does when a flow exceeds its timeout.
        if let Some(state) = self.connections.get(&key) {
            if now - state.first_seen_micros > self.flow_timeout_micros {
                self.finish(&key, FinishReason::FlowTimeout);
            } else if now - state.last_seen_micros > self.idle_timeout_micros {
                self.finish(&key, FinishReason::IdleTimeout);
            }
        }

        if !self.connections.contains_key(&key) {
            if self.connections.len() >= self.max_connections {
                self.evict_oldest();
            }
            self.connections
                .insert(key.clone(), ConnectionState::new(src, now));
        }

        let slot = (now, self.next_seq);
        self.next_seq += 1;
        let state = self
            .connections
            .get_mut(&key)
            .expect("connection inserted above");
        if let Some(old) = state.lru_slot.replace(slot) {
            self.lru.remove(&old);
        }
        self.lru.insert(slot, key.clone());

        state.observe(packet, src);

        if packet.tcp_flags.is_some_and(|f| f.rst) {
            self.finish(&key, FinishReason::Rst);
        } else if state.fin_fwd && state.fin_bwd {
            self.finish(&key, FinishReason::Fin);
        }
    }

    /// Finishes every connection that has been silent for longer than the
    /// idle timeout as of `now_micros`.
    pub fn expire_idle(&mut self, now_micros: i64) {
        while let Some((&(last_seen, _), _)) = self.lru.first_key_value() {
            if now_micros - last_seen <= self.idle_timeout_micros {
                break;
            }
            if let Some((_, key)) = self.lru.pop_first() {
                self.finish(&key, FinishReason::IdleTimeout);
            }
        }
    }

    /// Finishes everything still open, e.g. when a pcap replay hits EOF.
    pub fn finish_all(&mut self) {
        while let Some((_, key)) = self.lru.pop_first() {
            self.finish(&key, FinishReason::EndOfCapture);
        }
    }

    /// Hands out every connection finished since the last call.
    pub fn drain_finished(&mut self) -> Vec<FinishedConnection> {
        std::mem::take(&mut self.finished)
    }

    fn evict_oldest(&mut self) {
        if let Some((_, key)) = self.lru.pop_first() {
            self.finish(&key, FinishReason::CapacityEvicted);
        }
    }

    fn finish(&mut self, key: &ConnectionKey, reason: FinishReason) {
        let Some(state) = self.connections.remove(key) else {
            return;
        };
        if let Some(slot) = state.lru_slot {
            self.lru.remove(&slot);
        }
        // CICIDS's "Destination Port" is the port the initiator connected to.
        let destination = if state.initiator == key.lo {
            key.hi
        } else {
            key.lo
        };
        self.finished.push(FinishedConnection {
            key: key.clone(),
            initiator: state.initiator,
            reason,
            features: state.features(destination.port),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use parser::TcpFlags;
    use std::net::Ipv4Addr;

    const FLOW_TIMEOUT_SECS: u64 = 120;
    const IDLE_TIMEOUT_SECS: u64 = 30;
    const MAX_CONNECTIONS: usize = 1_000;

    fn ip(last_octet: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, last_octet))
    }

    fn table() -> ConnectionTable {
        ConnectionTable::new(FLOW_TIMEOUT_SECS, IDLE_TIMEOUT_SECS, MAX_CONNECTIONS)
    }

    fn tcp(
        src: (IpAddr, u16),
        dst: (IpAddr, u16),
        timestamp_micros: i64,
        payload_len: usize,
        flags: TcpFlags,
    ) -> PacketSummary {
        PacketSummary {
            timestamp_micros,
            src_ip: src.0,
            dst_ip: dst.0,
            src_port: Some(src.1),
            dst_port: Some(dst.1),
            protocol: Protocol::Tcp,
            tcp_flags: Some(flags),
            payload_len,
            eth_padding: 0,
        }
    }

    fn no_flags() -> TcpFlags {
        TcpFlags::default()
    }

    fn only_finished(table: &mut ConnectionTable) -> FinishedConnection {
        let mut finished = table.drain_finished();
        assert_eq!(finished.len(), 1);
        finished.pop().unwrap()
    }

    #[test]
    fn both_directions_merge_into_one_connection() {
        let client = (ip(1), 40_000);
        let server = (ip(2), 80);
        let mut t = table();

        t.record(&tcp(client, server, 0, 10, no_flags()));
        t.record(&tcp(server, client, 100, 20, no_flags()));
        assert_eq!(t.active_count(), 1);

        t.finish_all();
        let conn = only_finished(&mut t);
        assert_eq!(conn.features.total_fwd_packets, 1.0);
        assert_eq!(conn.features.total_bwd_packets, 1.0);
        assert_eq!(conn.features.total_length_fwd_packets, 10.0);
        assert_eq!(conn.features.total_length_bwd_packets, 20.0);
    }

    // The higher endpoint sends first, so normalization puts it in `hi` —
    // forward must still follow the first packet, not key order.
    #[test]
    fn first_packet_defines_forward() {
        let higher = (ip(9), 50_000);
        let lower = (ip(1), 22);
        let mut t = table();

        t.record(&tcp(higher, lower, 0, 5, no_flags()));
        t.record(&tcp(lower, higher, 10, 7, no_flags()));
        t.record(&tcp(lower, higher, 20, 7, no_flags()));
        t.finish_all();

        let conn = only_finished(&mut t);
        assert_eq!(
            conn.initiator,
            Endpoint {
                ip: ip(9),
                port: 50_000
            }
        );
        assert_eq!(conn.features.total_fwd_packets, 1.0);
        assert_eq!(conn.features.total_bwd_packets, 2.0);
        assert_eq!(conn.features.destination_port, 22.0);
    }

    #[test]
    fn running_stats_match_hand_computed_values() {
        let client = (ip(1), 40_000);
        let server = (ip(2), 80);
        let mut t = table();

        // Forward lengths 10, 20, 30 at 0, 1000, 3000 us.
        t.record(&tcp(client, server, 0, 10, no_flags()));
        t.record(&tcp(client, server, 1_000, 20, no_flags()));
        t.record(&tcp(client, server, 3_000, 30, no_flags()));
        t.finish_all();

        let f = only_finished(&mut t).features;
        assert_eq!(f.fwd_packet_length_min, 10.0);
        assert_eq!(f.fwd_packet_length_max, 30.0);
        assert_eq!(f.fwd_packet_length_mean, 20.0);
        // Sample std of 10, 20, 30 is exactly 10.
        assert!((f.fwd_packet_length_std - 10.0).abs() < 1e-9);

        // IATs 1000 and 2000: mean 1500, sample std sqrt(500_000).
        assert_eq!(f.flow_iat_min, 1_000.0);
        assert_eq!(f.flow_iat_max, 2_000.0);
        assert_eq!(f.flow_iat_mean, 1_500.0);
        assert!((f.flow_iat_std - 500_000f64.sqrt()).abs() < 1e-9);
        assert_eq!(f.fwd_iat_total, 3_000.0);
        assert_eq!(f.flow_duration, 3_000.0);

        // 60 bytes over 3 ms.
        assert!((f.flow_bytes_per_sec - 20_000.0).abs() < 1e-6);
    }

    #[test]
    fn rst_finishes_connection_immediately() {
        let client = (ip(1), 40_000);
        let server = (ip(2), 80);
        let mut t = table();

        let syn = TcpFlags {
            syn: true,
            ..no_flags()
        };
        let rst = TcpFlags {
            rst: true,
            ack: true,
            ..no_flags()
        };
        t.record(&tcp(client, server, 0, 0, syn));
        t.record(&tcp(server, client, 10, 0, rst));

        assert_eq!(t.active_count(), 0);
        let conn = only_finished(&mut t);
        assert_eq!(conn.reason, FinishReason::Rst);
        assert_eq!(conn.features.syn_flag_count, 1.0);
        assert_eq!(conn.features.rst_flag_count, 1.0);
    }

    #[test]
    fn fin_finishes_only_once_both_sides_close() {
        let client = (ip(1), 40_000);
        let server = (ip(2), 80);
        let mut t = table();

        let fin = TcpFlags {
            fin: true,
            ack: true,
            ..no_flags()
        };
        t.record(&tcp(client, server, 0, 0, fin));
        assert_eq!(t.active_count(), 1);
        assert!(t.drain_finished().is_empty());

        t.record(&tcp(server, client, 10, 0, fin));
        assert_eq!(t.active_count(), 0);
        assert_eq!(only_finished(&mut t).reason, FinishReason::Fin);
    }

    #[test]
    fn idle_connection_expires_on_tick() {
        let mut t = table();
        t.record(&tcp((ip(1), 40_000), (ip(2), 80), 0, 0, no_flags()));

        let idle = IDLE_TIMEOUT_SECS as i64 * MICROS_PER_SEC;
        t.expire_idle(idle);
        assert_eq!(
            t.active_count(),
            1,
            "exactly at the timeout is not idle yet"
        );

        t.expire_idle(idle + 1);
        assert_eq!(t.active_count(), 0);
        assert_eq!(only_finished(&mut t).reason, FinishReason::IdleTimeout);
    }

    #[test]
    fn flow_timeout_splits_long_connection_on_next_packet() {
        let client = (ip(1), 40_000);
        let server = (ip(2), 80);
        let mut t = table();

        // Packets every 10 s stay under the idle timeout but the flow runs
        // past the 120 s flow timeout.
        let step = 10 * MICROS_PER_SEC;
        for i in 0..=12 {
            t.record(&tcp(client, server, i * step, 1, no_flags()));
        }
        assert!(t.drain_finished().is_empty());

        t.record(&tcp(client, server, 13 * step, 1, no_flags()));
        let old = only_finished(&mut t);
        assert_eq!(old.reason, FinishReason::FlowTimeout);
        assert_eq!(old.features.total_fwd_packets, 13.0);
        assert_eq!(
            t.active_count(),
            1,
            "the late packet starts a new connection"
        );
    }

    #[test]
    fn full_table_evicts_least_recently_seen() {
        let mut t = ConnectionTable::new(FLOW_TIMEOUT_SECS, IDLE_TIMEOUT_SECS, 2);
        let server = (ip(100), 80);

        t.record(&tcp((ip(1), 1), server, 0, 0, no_flags()));
        t.record(&tcp((ip(2), 2), server, 10, 0, no_flags()));
        // Touch the first connection again, so the second is now oldest.
        t.record(&tcp((ip(1), 1), server, 20, 0, no_flags()));

        t.record(&tcp((ip(3), 3), server, 30, 0, no_flags()));
        assert_eq!(t.active_count(), 2);

        let evicted = only_finished(&mut t);
        assert_eq!(evicted.reason, FinishReason::CapacityEvicted);
        assert_eq!(evicted.initiator, Endpoint { ip: ip(2), port: 2 });
    }

    #[test]
    fn icmp_without_ports_uses_port_zero() {
        let mut t = table();
        let ping = PacketSummary {
            timestamp_micros: 0,
            src_ip: ip(1),
            dst_ip: ip(2),
            src_port: None,
            dst_port: None,
            protocol: Protocol::Icmp,
            tcp_flags: None,
            payload_len: 56,
            eth_padding: 0,
        };
        let reply = PacketSummary {
            src_ip: ip(2),
            dst_ip: ip(1),
            timestamp_micros: 500,
            ..ping.clone()
        };

        t.record(&ping);
        t.record(&reply);
        t.finish_all();

        let conn = only_finished(&mut t);
        assert_eq!(conn.features.destination_port, 0.0);
        assert_eq!(conn.features.total_fwd_packets, 1.0);
        assert_eq!(conn.features.total_bwd_packets, 1.0);
    }

    // An nmap SYN probe (2 bytes of padding) answered by a RST (6 bytes):
    // the CICIDS PortScan rows show exactly these 2/6 lengths.
    #[test]
    fn lengths_include_ethernet_padding_like_cicflowmeter() {
        let scanner = (ip(1), 40_000);
        let target = (ip(2), 80);
        let mut t = table();

        let probe = PacketSummary {
            eth_padding: 2,
            ..tcp(
                scanner,
                target,
                0,
                0,
                TcpFlags {
                    syn: true,
                    ..no_flags()
                },
            )
        };
        let reply = PacketSummary {
            eth_padding: 6,
            ..tcp(
                target,
                scanner,
                40,
                0,
                TcpFlags {
                    rst: true,
                    ack: true,
                    ..no_flags()
                },
            )
        };
        t.record(&probe);
        t.record(&reply);

        let f = only_finished(&mut t).features;
        assert_eq!(f.total_length_fwd_packets, 2.0);
        assert_eq!(f.total_length_bwd_packets, 6.0);
        assert_eq!(f.max_packet_length, 6.0);
    }

    // Values from a real CICIDS2017 PortScan row (one 2-byte probe, one
    // 6-byte reply), which only work out if the first packet is counted
    // twice: mean of {2, 2, 6} and (2 + 2 + 6) / 2.
    #[test]
    fn overall_length_stats_count_first_packet_twice_like_cicflowmeter() {
        let scanner = (ip(1), 40_000);
        let target = (ip(2), 80);
        let mut t = table();

        t.record(&tcp(scanner, target, 0, 2, no_flags()));
        t.record(&tcp(target, scanner, 40, 6, no_flags()));
        t.finish_all();

        let f = only_finished(&mut t).features;
        assert!((f.packet_length_mean - 10.0 / 3.0).abs() < 1e-9);
        assert!((f.packet_length_std - 2.309_401_077).abs() < 1e-6);
        assert_eq!(f.min_packet_length, 2.0);
        assert_eq!(f.max_packet_length, 6.0);
        assert_eq!(f.average_packet_size, 5.0);

        // Direction-specific and rate features use the real packets only.
        assert_eq!(f.fwd_packet_length_mean, 2.0);
        assert_eq!(f.total_length_fwd_packets + f.total_length_bwd_packets, 8.0);
        assert!((f.flow_bytes_per_sec - 8.0 / 40e-6).abs() < 1e-6);
        assert!((f.flow_packets_per_sec - 2.0 / 40e-6).abs() < 1e-6);
    }

    // Every model feature must resolve to a field, and the broken flag
    // counts must stay out of the model even though `value` knows them.
    #[test]
    fn model_features_all_resolve_and_exclude_flag_counts() {
        let mut t = table();
        t.record(&tcp((ip(1), 40_000), (ip(2), 80), 0, 10, no_flags()));
        t.finish_all();
        let f = only_finished(&mut t).features;

        for name in MODEL_FEATURES {
            assert!(f.value(name).is_some(), "{name} doesn't map to a field");
        }
        for flag in [
            "fin_flag_count",
            "syn_flag_count",
            "rst_flag_count",
            "ack_flag_count",
        ] {
            assert!(!MODEL_FEATURES.contains(&flag));
            assert!(f.value(flag).is_some());
        }
        assert_eq!(f.value("not_a_feature"), None);
        assert_eq!(f.value("total_length_fwd_packets"), Some(10.0));
    }

    #[test]
    fn single_packet_connection_reports_zero_rates() {
        let mut t = table();
        t.record(&tcp(
            (ip(1), 40_000),
            (ip(2), 80),
            0,
            0,
            TcpFlags {
                syn: true,
                ..no_flags()
            },
        ));
        t.finish_all();

        let f = only_finished(&mut t).features;
        assert_eq!(f.flow_duration, 0.0);
        assert_eq!(f.flow_bytes_per_sec, 0.0);
        assert_eq!(f.flow_packets_per_sec, 0.0);
        assert_eq!(f.flow_iat_mean, 0.0);
        assert_eq!(f.bwd_packet_length_max, 0.0);
    }
}
