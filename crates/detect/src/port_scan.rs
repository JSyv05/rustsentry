//! Week 7: Port scan detector.
//! Alert when a single source IP contacts at or more than N distinct destination
//! ports within the configured window.

use crate::{Alert, AlertKind, DetectorConfig};
use flow::SlidingWindowCounters;
use std::collections::HashMap;
use std::net::IpAddr;

pub fn check(
    _counters: &SlidingWindowCounters,
    _cfg: &DetectorConfig,
    now_micros: i64,
) -> Vec<Alert> {
    let mut per_ip: HashMap<IpAddr, usize> = HashMap::new();
    for flow in _counters.flows() {
        let entry: &mut usize = per_ip.entry(flow.key.src_ip).or_default();
        *entry = (*entry).max(flow.distinct_dst_ports);
    }
    per_ip
        .into_iter()
        .filter(|(_, ports)| *ports as u64 >= _cfg.distinct_ports_threshold)
        .map(|(src, ports)| Alert {
            kind: AlertKind::PortScan,
            target: src,
            detected_at_micros: now_micros,
            detail: format!("{src} probed {ports} distinct ports in window"),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use crate::test_utils;
    use flow::SlidingWindowCounters;
    use parser::{MICROS_PER_SEC, PacketSummary, TcpFlags};

    const WINDOW_SECS: u64 = 10;
    const SYN_WITHOUT_ACK_THRESHOLD: u64 = 100;
    const DISTINCT_PORTS_THRESHOLD: u64 = 20;
    const DUMP_INTERVAL_SECS: u64 = 5;
    #[test]
    fn below_threshold_no_alert() {
        let clt_ip = test_utils::ip(0);
        let tgt_ip = test_utils::ip(1);

        let cfg = test_utils::sample_config(
            WINDOW_SECS,
            SYN_WITHOUT_ACK_THRESHOLD,
            DISTINCT_PORTS_THRESHOLD,
            DUMP_INTERVAL_SECS,
        );

        let mut ctr = SlidingWindowCounters::new(cfg.window_secs);

        for n in 0..cfg.distinct_ports_threshold - 1 {
            let clt_sum = test_utils::sample_tcp_packet(
                clt_ip,
                tgt_ip,
                Some(1),
                Some(n as u16 + 2),
                Some(TcpFlags {
                    ..TcpFlags::default()
                }),
            );

            test_utils::record_tcp_packet(&mut ctr, &clt_sum);
        }

        let alerts = super::check(&ctr, &cfg, 0);

        assert!(alerts.is_empty());
    }

    #[test]
    fn many_ports_one_host_alerts_on_scanner() {
        let clt_ip = test_utils::ip(0);
        let tgt_ip = test_utils::ip(1);

        let cfg = test_utils::sample_config(
            WINDOW_SECS,
            SYN_WITHOUT_ACK_THRESHOLD,
            DISTINCT_PORTS_THRESHOLD,
            DUMP_INTERVAL_SECS,
        );

        let mut ctr = SlidingWindowCounters::new(cfg.window_secs);

        for n in 0..cfg.distinct_ports_threshold {
            let clt_sum = test_utils::sample_tcp_packet(
                clt_ip,
                tgt_ip,
                Some(1),
                Some(n as u16 + 2),
                Some(TcpFlags {
                    ..TcpFlags::default()
                }),
            );

            test_utils::record_tcp_packet(&mut ctr, &clt_sum);
        }

        let alerts = super::check(&ctr, &cfg, 0);

        assert!(!alerts.is_empty());
        assert_eq!(alerts[0].target, clt_ip);
        assert_eq!(alerts[0].kind, crate::AlertKind::PortScan);
    }

    #[test]
    fn same_port_many_hosts_no_alert() {
        let clt_ip = test_utils::ip(0);

        let cfg = test_utils::sample_config(
            WINDOW_SECS,
            SYN_WITHOUT_ACK_THRESHOLD,
            DISTINCT_PORTS_THRESHOLD,
            DUMP_INTERVAL_SECS,
        );

        let mut ctr = SlidingWindowCounters::new(cfg.window_secs);

        for n in 0..cfg.distinct_ports_threshold {
            let tgt_ip = test_utils::ip(n as u8 + 1);
            let clt_sum = test_utils::sample_tcp_packet(
                clt_ip,
                tgt_ip,
                Some(1),
                Some(2),
                Some(TcpFlags::default()),
            );

            test_utils::record_tcp_packet(&mut ctr, &clt_sum);
        }

        let alerts = super::check(&ctr, &cfg, 0);

        assert!(alerts.is_empty());
    }
    // A scan that has aged out of the window must stop alerting, even though
    // its flow is still active on other traffic.
    #[test]
    fn scan_ages_out_of_window() {
        let clt_ip = test_utils::ip(0);
        let tgt_ip = test_utils::ip(1);

        let cfg = test_utils::sample_config(
            WINDOW_SECS,
            SYN_WITHOUT_ACK_THRESHOLD,
            DISTINCT_PORTS_THRESHOLD,
            DUMP_INTERVAL_SECS,
        );

        let mut ctr = SlidingWindowCounters::new(cfg.window_secs);

        for n in 0..cfg.distinct_ports_threshold {
            let scan_pkt = test_utils::sample_tcp_packet(
                clt_ip,
                tgt_ip,
                Some(1),
                Some(n as u16 + 2),
                Some(TcpFlags::default()),
            );
            test_utils::record_tcp_packet(&mut ctr, &scan_pkt);
        }
        assert_eq!(super::check(&ctr, &cfg, 0).len(), 1);

        let later = 20 * MICROS_PER_SEC;
        let keepalive = PacketSummary {
            timestamp_micros: later,
            ..test_utils::sample_tcp_packet(
                clt_ip,
                tgt_ip,
                Some(1),
                Some(2),
                Some(TcpFlags::default()),
            )
        };
        test_utils::record_tcp_packet(&mut ctr, &keepalive);
        ctr.evict_stale(later);

        assert!(super::check(&ctr, &cfg, later).is_empty());
    }

    // Records one packet per port, threshold-many ports, and runs the check.
    fn check_one_per_port(packet_for_port: impl Fn(u16) -> PacketSummary) -> Vec<crate::Alert> {
        let cfg = test_utils::sample_config(
            WINDOW_SECS,
            SYN_WITHOUT_ACK_THRESHOLD,
            DISTINCT_PORTS_THRESHOLD,
            DUMP_INTERVAL_SECS,
        );
        let mut ctr = SlidingWindowCounters::new(cfg.window_secs);
        for n in 0..cfg.distinct_ports_threshold {
            test_utils::record_tcp_packet(&mut ctr, &packet_for_port(n as u16));
        }
        super::check(&ctr, &cfg, 0)
    }

    // Regression test for the 4SICS false positive: a server's SYN-ACK
    // replies go to many client source ports, which isn't a scan.
    #[test]
    fn server_syn_acks_to_many_client_ports_no_alert() {
        let server = test_utils::ip(1);
        let syn_ack = TcpFlags {
            syn: true,
            ack: true,
            ..TcpFlags::default()
        };
        let alerts = check_one_per_port(|n| {
            test_utils::sample_tcp_packet(
                server,
                test_utils::ip(0),
                Some(102),
                Some(50_000 + n),
                Some(syn_ack),
            )
        });
        assert!(alerts.is_empty());
    }

    #[test]
    fn syn_scan_alerts_on_scanner() {
        let scanner = test_utils::ip(0);
        let syn = TcpFlags {
            syn: true,
            ..TcpFlags::default()
        };
        let alerts = check_one_per_port(|n| {
            test_utils::sample_tcp_packet(
                scanner,
                test_utils::ip(1),
                Some(40_000),
                Some(n + 1),
                Some(syn),
            )
        });
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].target, scanner);
    }

    // FIN/Null/Xmas probes carry no ACK, so they count like SYNs do.
    #[test]
    fn fin_scan_alerts_on_scanner() {
        let scanner = test_utils::ip(0);
        let fin = TcpFlags {
            fin: true,
            ..TcpFlags::default()
        };
        let alerts = check_one_per_port(|n| {
            test_utils::sample_tcp_packet(
                scanner,
                test_utils::ip(1),
                Some(40_000),
                Some(n + 1),
                Some(fin),
            )
        });
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].target, scanner);
    }

    // UDP has no handshake; replies go back to high client ports, so a busy
    // UDP server (DNS here) must not look like a scanner.
    #[test]
    fn udp_server_replies_to_high_ports_no_alert() {
        let dns_server = test_utils::ip(1);
        let alerts = check_one_per_port(|n| {
            test_utils::sample_udp_packet(dns_server, test_utils::ip(0), Some(53), Some(50_000 + n))
        });
        assert!(alerts.is_empty());
    }

    #[test]
    fn udp_scan_of_low_ports_alerts_on_scanner() {
        let scanner = test_utils::ip(0);
        let alerts = check_one_per_port(|n| {
            test_utils::sample_udp_packet(scanner, test_utils::ip(1), Some(40_000), Some(n + 1))
        });
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].target, scanner);
    }
}
