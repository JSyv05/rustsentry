//! Week 11: ML-based connection classifier — the project's AI component.
//!
//! Loads a decision tree trained offline by `rustsentry-train` (see
//! `crate::model`), classifies each connection finished by
//! `flow::connection::ConnectionTable` as benign or attack, and emits
//! `AlertKind::MlFlagged` alerts.
//!
//! Unlike `syn_flood`/`port_scan`, which read the sliding-window table, this
//! runs on finished connections, because the model was trained on
//! CICIDS2017's per-connection rows (see DECISIONS.md, 12/22/2026).

use crate::model::{ATTACK, ModelFile, TrainingInfo};
use crate::{Alert, AlertKind};
use anyhow::{Context, bail};
use flow::connection::{Endpoint, FinishedConnection, MODEL_FEATURES};
use linfa::prelude::Predict;
use ndarray::Array2;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::BufReader;
use std::net::IpAddr;
use std::path::Path;

pub struct MlClassifier {
    model: ModelFile,
}

/// Flagged connections from one source within a single `classify` call.
#[derive(Default)]
struct SourceSummary {
    total: usize,
    flagged: usize,
    dst_hosts: BTreeSet<IpAddr>,
    dst_ports: BTreeSet<u16>,
}

impl MlClassifier {
    /// Loads a model file written by `rustsentry-train`.
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
        let model: ModelFile = serde_json::from_reader(BufReader::new(file))
            .with_context(|| format!("parsing model file {}", path.display()))?;
        Self::from_model(model).with_context(|| format!("loading {}", path.display()))
    }

    /// Loads a model from JSON text, e.g. one compiled into the binary.
    pub fn from_json(json: &str) -> anyhow::Result<Self> {
        let model: ModelFile = serde_json::from_str(json).context("parsing model JSON")?;
        Self::from_model(model)
    }

    /// Refuses models whose features this build can't produce, so a model
    /// from a mismatched training run fails at startup instead of
    /// classifying garbage.
    pub fn from_model(model: ModelFile) -> anyhow::Result<Self> {
        if model.feature_names.is_empty() {
            bail!("model has no features");
        }
        for name in &model.feature_names {
            if !MODEL_FEATURES.contains(&name.as_str()) {
                bail!(
                    "model uses feature `{name}`, which isn't one of flow::connection's model features"
                );
            }
        }
        Ok(Self { model })
    }

    pub fn training(&self) -> &TrainingInfo {
        &self.model.training
    }

    /// Classifies a batch of finished connections. Flagged connections are
    /// grouped by the host that initiated them, one alert per source, so a
    /// port scan's thousands of probes produce one alert per tick, not
    /// thousands.
    pub fn classify(&self, connections: &[FinishedConnection], now_micros: i64) -> Vec<Alert> {
        if connections.is_empty() {
            return Vec::new();
        }

        let names = &self.model.feature_names;
        let mut values = Vec::with_capacity(connections.len() * names.len());
        for conn in connections {
            for name in names {
                values.push(
                    conn.features
                        .value(name)
                        .expect("feature names validated in from_model"),
                );
            }
        }
        let records = Array2::from_shape_vec((connections.len(), names.len()), values)
            .expect("one value per feature per connection");
        let predicted = self.model.tree.predict(&records);

        let mut per_source: BTreeMap<IpAddr, SourceSummary> = BTreeMap::new();
        for (conn, &class) in connections.iter().zip(predicted.iter()) {
            let summary = per_source.entry(conn.initiator.ip).or_default();
            summary.total += 1;
            if class == ATTACK {
                let dst = destination(conn);
                summary.flagged += 1;
                summary.dst_hosts.insert(dst.ip);
                summary.dst_ports.insert(dst.port);
            }
        }

        per_source
            .into_iter()
            .filter(|(_, s)| s.flagged > 0)
            .map(|(src, s)| Alert {
                kind: AlertKind::MlFlagged,
                target: src,
                detected_at_micros: now_micros,
                detail: format!(
                    "{} of {} finished connections from {src} classified as attack \
                     ({} destination host(s), {} destination port(s))",
                    s.flagged,
                    s.total,
                    s.dst_hosts.len(),
                    s.dst_ports.len()
                ),
            })
            .collect()
    }
}

/// The endpoint the initiator connected to.
fn destination(conn: &FinishedConnection) -> Endpoint {
    if conn.initiator == conn.key.lo {
        conn.key.hi
    } else {
        conn.key.lo
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{BENIGN, Metrics};
    use flow::connection::ConnectionTable;
    use linfa::prelude::*;
    use linfa_trees::DecisionTree;
    use ndarray::array;
    use parser::{PacketSummary, Protocol, TcpFlags};
    use std::net::Ipv4Addr;

    fn ip(last_octet: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, last_octet))
    }

    // Toy model on one feature: single-packet connections are attacks,
    // connections with several forward packets are benign.
    fn toy_model(feature_names: Vec<String>) -> ModelFile {
        let tree = DecisionTree::params()
            .fit(&Dataset::new(
                array![[1.0], [1.0], [6.0], [8.0]],
                array![ATTACK, ATTACK, BENIGN, BENIGN],
            ))
            .unwrap();
        ModelFile {
            feature_names,
            tree,
            training: TrainingInfo {
                dataset: "toy".into(),
                seed: 0,
                max_depth: 1,
                test_ratio: 0.0,
                train_rows: 4,
                test_rows: 0,
                test_metrics: Metrics::from_predictions(&[], &[]),
            },
        }
    }

    fn classifier() -> MlClassifier {
        MlClassifier::from_model(toy_model(vec!["total_fwd_packets".into()])).unwrap()
    }

    fn tcp(src: (IpAddr, u16), dst: (IpAddr, u16), timestamp_micros: i64) -> PacketSummary {
        PacketSummary {
            timestamp_micros,
            src_ip: src.0,
            dst_ip: dst.0,
            src_port: Some(src.1),
            dst_port: Some(dst.1),
            protocol: Protocol::Tcp,
            tcp_flags: Some(TcpFlags::default()),
            payload_len: 0,
            eth_padding: 0,
        }
    }

    // Real FinishedConnections, built through the same table the pipeline
    // uses: a scanner sending one packet to each of 3 ports on 2 hosts, and
    // a benign client sending 6 packets on one connection.
    fn connections() -> Vec<FinishedConnection> {
        let mut table = ConnectionTable::new(120, 30, 1_000);
        for host in [ip(2), ip(3)] {
            for port in [22, 80, 443] {
                table.record(&tcp((ip(1), 50_000), (host, port), 0));
            }
        }
        for t in 0..6 {
            table.record(&tcp((ip(9), 40_000), (ip(2), 80), t));
        }
        table.finish_all();
        table.drain_finished()
    }

    #[test]
    fn flagged_connections_aggregate_into_one_alert_per_source() {
        let alerts = classifier().classify(&connections(), 42);

        assert_eq!(alerts.len(), 1, "benign client must not be flagged");
        let alert = &alerts[0];
        assert!(matches!(alert.kind, AlertKind::MlFlagged));
        assert_eq!(alert.target, ip(1));
        assert_eq!(alert.detected_at_micros, 42);
        assert_eq!(
            alert.detail,
            "6 of 6 finished connections from 10.0.0.1 classified as attack \
             (2 destination host(s), 3 destination port(s))"
        );
    }

    #[test]
    fn no_connections_means_no_alerts() {
        assert!(classifier().classify(&[], 0).is_empty());
    }

    #[test]
    fn rejects_models_with_features_this_build_cannot_produce() {
        for bad in ["not_a_feature", "syn_flag_count"] {
            let err = MlClassifier::from_model(toy_model(vec![bad.into()]))
                .err()
                .expect("model should be rejected");
            assert!(err.to_string().contains(bad), "{err}");
        }
        assert!(MlClassifier::from_model(toy_model(vec![])).is_err());
    }

    #[test]
    fn loads_a_model_file_from_disk() {
        let path =
            std::env::temp_dir().join(format!("rustsentry-model-test-{}.json", std::process::id()));
        let model = toy_model(vec!["total_fwd_packets".into()]);
        std::fs::write(&path, serde_json::to_string(&model).unwrap()).unwrap();

        let loaded = MlClassifier::load(&path);
        std::fs::remove_file(&path).unwrap();

        let loaded = loaded.unwrap();
        assert_eq!(loaded.training().dataset, "toy");
        assert_eq!(loaded.classify(&connections(), 0).len(), 1);
    }
}
