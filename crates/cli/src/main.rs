//! Entry point: wires capture -> parser -> flow -> detect together and
//! prints/logs alerts. Week 1 goal: this compiles and runs, even if every
//! stage below it is still a todo!().
use anyhow::Context;
use capture::{FrameEvent, FrameSource, LiveCapture, PcapFileReplay};
use chrono::DateTime;
use clap::Parser;
use detect::cooldown::AlertCooldown;
use detect::ml_classifier::MlClassifier;
use detect::{Alert, DetectorConfig};
use flow::connection::ConnectionTable;
use flow::{FlowKey, SlidingWindowCounters};
use parser::MICROS_PER_SEC;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

const SYSTEM_CONFIG: &str = "/etc/rustsentry/thresholds.toml";
const DEFAULT_CONFIG: &str = include_str!("../../../config/thresholds.toml");
const SYSTEM_MODEL: &str = "/etc/rustsentry/model.json";
// Committed default model (see DECISIONS.md), so ML detection works with no
// setup. Retraining changes this built-in copy only after a rebuild.
const DEFAULT_MODEL: &str = include_str!("../../../models/decision_tree.json");

// Connection table limits (ML feature extraction). 120 s matches the flow
// timeout CICIDS2017 was generated with; the idle timeout and cap bound
// memory under floods. Candidates for thresholds.toml once tuned.
const CONNECTION_FLOW_TIMEOUT_SECS: u64 = 120;
const CONNECTION_IDLE_TIMEOUT_SECS: u64 = 30;
const MAX_CONNECTIONS: usize = 100_000;

#[derive(Parser, Debug)]
#[command(version, about, long_about = None)]
struct Args {
    #[arg(long)]
    list_devices: bool,

    #[arg(
        long = "live",
        value_name = "DEVICE",
        require_equals = true,
        conflicts_with = "pcap"
    )]
    live: Option<Option<String>>,

    #[arg(long = "config", value_name = "PATH_TO_CONFIG")]
    path: Option<String>,

    #[arg(value_name = "PATH_TO_PCAP")]
    pcap: Option<String>,

    #[arg(long = "alert-log", value_name = "PATH")]
    alert_log: Option<PathBuf>,

    /// Trained model from `rustsentry-train`. Defaults to
    /// /etc/rustsentry/model.json if present, else the built-in model.
    #[arg(long = "model", value_name = "PATH", conflicts_with = "no_ml")]
    model: Option<PathBuf>,

    /// Run only the rule-based detectors (e.g. for rule-based vs. ML
    /// comparisons).
    #[arg(long = "no-ml")]
    no_ml: bool,
}

fn load_config(explicit: Option<&str>) -> anyhow::Result<DetectorConfig> {
    let (text, source) = match explicit {
        Some(path) => (
            fs::read_to_string(path).with_context(|| format!("reading config {path}"))?,
            path,
        ),
        None => match fs::read_to_string(SYSTEM_CONFIG) {
            Ok(text) => (text, SYSTEM_CONFIG),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                tracing::info!("no config at {SYSTEM_CONFIG}, using built-in defaults");
                (DEFAULT_CONFIG.to_string(), "built-in defaults")
            }
            Err(e) => {
                return Err(e).with_context(|| format!("reading config {SYSTEM_CONFIG}"));
            }
        },
    };
    toml::from_str(&text).with_context(|| format!("parsing config ({source})"))
}

/// Same layering as `load_config`: an explicit `--model`, then the system
/// path, then the model compiled into the binary.
fn load_classifier(explicit: Option<&Path>) -> anyhow::Result<(MlClassifier, String)> {
    if let Some(path) = explicit {
        return Ok((MlClassifier::load(path)?, path.display().to_string()));
    }
    let system = Path::new(SYSTEM_MODEL);
    if system.exists() {
        return Ok((MlClassifier::load(system)?, SYSTEM_MODEL.to_string()));
    }
    let classifier = MlClassifier::from_json(DEFAULT_MODEL).context("loading built-in model")?;
    Ok((classifier, "built-in model".to_string()))
}

fn is_due(dump_micros: &mut Option<i64>, dump_interval: i64, now_micros: i64) -> bool {
    let due = *dump_micros.get_or_insert(now_micros + dump_interval);
    if now_micros >= due {
        *dump_micros = Some(due + dump_interval); // or current_micros + dump_interval
        true
    } else {
        false
    }
}

fn dump(counter: &SlidingWindowCounters, now_micros: i64) {
    let readable = DateTime::from_timestamp_micros(now_micros)
        .map(|dt| dt.format("%Y-%m-%d %H:%M:%S%.6f UTC").to_string())
        .unwrap_or_else(|| now_micros.to_string());

    tracing::debug!("--- flow table @ {} ---", readable);
    for flow in counter.flows() {
        tracing::debug!(
            "{} -> {} [{:?}]: {} pkts, {} bytes, {} syn, {} ack, {} dst ports",
            flow.key.src_ip,
            flow.key.dst_ip,
            flow.key.protocol,
            flow.packet_count,
            flow.byte_count,
            flow.syn_count,
            flow.ack_count,
            flow.distinct_dst_ports
        );
    }
}

fn write_alerts(out: &mut dyn Write, alerts: Vec<Alert>) -> anyhow::Result<()> {
    for alert in alerts {
        let mut line = serde_json::to_string(&alert)?;
        line.push('\n');
        out.write_all(line.as_bytes())?;
    }
    Ok(())
}

fn tick(
    counters: &mut SlidingWindowCounters,
    connections: &mut ConnectionTable,
    classifier: Option<&MlClassifier>,
    cooldown: &mut AlertCooldown,
    cfg: &DetectorConfig,
    now_micros: i64,
    out: &mut dyn Write,
) -> anyhow::Result<()> {
    counters.evict_stale(now_micros);
    connections.expire_idle(now_micros);
    dump(counters, now_micros);
    let mut alerts = detect::syn_flood::check(counters, cfg, now_micros);
    alerts.extend(detect::port_scan::check(counters, cfg, now_micros));
    alerts.extend(classify_finished(connections, classifier, now_micros));
    write_alerts(out, cooldown.filter(alerts, now_micros))?;
    out.flush()?;
    Ok(())
}

/// Drains finished connections and, if a model is loaded, classifies them.
/// Draining happens either way so the finished buffer can't grow unbounded.
fn classify_finished(
    connections: &mut ConnectionTable,
    classifier: Option<&MlClassifier>,
    now_micros: i64,
) -> Vec<Alert> {
    let finished = connections.drain_finished();
    tracing::debug!(
        "{} connections finished, {} active",
        finished.len(),
        connections.active_count()
    );
    match classifier {
        Some(classifier) => classifier.classify(&finished, now_micros),
        None => Vec::new(),
    }
}

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let args = Args::parse();

    if args.list_devices {
        for device in capture::list_devices()? {
            println!(
                "{}\t{}",
                device.name,
                device.desc.as_deref().unwrap_or("(no description)")
            );
        }
        return Ok(());
    }

    let mut source: Box<dyn FrameSource> = match args.live {
        Some(None) => Box::new(LiveCapture::new()?),

        Some(Some(arg)) => Box::new(LiveCapture::on_device(&arg)?),

        None => match args.pcap {
            Some(path) => Box::new(PcapFileReplay::new(path)?),
            None => anyhow::bail!("no input source: pass --live[=DEVICE] or a PCAP path"),
        },
    };

    let cfg = load_config(args.path.as_deref())?;

    let dump_interval_micros: i64 = cfg.dump_interval_secs as i64 * MICROS_PER_SEC;
    let mut next_dump_micros: Option<i64> = None;

    let mut last_tick = Instant::now();
    let tick_interval = Duration::from_secs(cfg.dump_interval_secs);

    let mut alert_out: Box<dyn Write> = match &args.alert_log {
        Some(path) => Box::new(
            OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .with_context(|| format!("opening alert log {}", path.display()))?,
        ),
        None => Box::new(std::io::stdout()),
    };

    tracing::info!("rustsentry starting up");

    let mut counters = SlidingWindowCounters::new(cfg.window_secs);
    let classifier = if args.no_ml {
        tracing::info!("--no-ml given; ML classifier disabled");
        None
    } else {
        let (classifier, source) = load_classifier(args.model.as_deref())?;
        let training = classifier.training();
        tracing::info!(
            "ML classifier loaded from {} (trained on {}, seed {}, test F1 {:.4}, FPR {:.4})",
            source,
            training.dataset,
            training.seed,
            training.test_metrics.f1(),
            training.test_metrics.false_positive_rate()
        );
        Some(classifier)
    };
    let mut cooldown = AlertCooldown::new(cfg.alert_cooldown_secs);
    // Packet time of the last frame, used as "now" at end of capture.
    let mut last_packet_micros = 0;

    let mut connections = ConnectionTable::new(
        CONNECTION_FLOW_TIMEOUT_SECS,
        CONNECTION_IDLE_TIMEOUT_SECS,
        MAX_CONNECTIONS,
    );
    loop {
        match source.next_frame()? {
            FrameEvent::Frame(frame) => {
                if let Some(summary) = parser::parse_frame(&frame.data, frame.timestamp_micros) {
                    let key = FlowKey {
                        src_ip: summary.src_ip,
                        dst_ip: summary.dst_ip,
                        protocol: summary.protocol,
                    };

                    counters.record(key, &summary);
                    connections.record(&summary);
                    last_packet_micros = summary.timestamp_micros;

                    if is_due(
                        &mut next_dump_micros,
                        dump_interval_micros,
                        summary.timestamp_micros,
                    ) {
                        tick(
                            &mut counters,
                            &mut connections,
                            classifier.as_ref(),
                            &mut cooldown,
                            &cfg,
                            summary.timestamp_micros,
                            &mut *alert_out,
                        )?;
                    }
                }
            }
            FrameEvent::Timeout => {
                if last_tick.elapsed() >= tick_interval {
                    last_tick = Instant::now();
                    let now_micros = SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)?
                        .as_micros() as i64;

                    if is_due(&mut next_dump_micros, dump_interval_micros, now_micros) {
                        tick(
                            &mut counters,
                            &mut connections,
                            classifier.as_ref(),
                            &mut cooldown,
                            &cfg,
                            now_micros,
                            &mut *alert_out,
                        )?;
                    }
                }
            }
            FrameEvent::Eof => {
                // Replay ended: whatever is still open won't get more
                // packets, so finish and classify it before exiting.
                connections.finish_all();
                let alerts =
                    classify_finished(&mut connections, classifier.as_ref(), last_packet_micros);
                write_alerts(&mut *alert_out, cooldown.filter(alerts, last_packet_micros))?;
                alert_out.flush()?;
                break;
            }
        };
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use detect::AlertKind;
    use std::net::{IpAddr, Ipv4Addr};

    fn alert(kind: AlertKind, last_octet: u8, at: i64) -> Alert {
        Alert {
            kind,
            target: IpAddr::V4(Ipv4Addr::new(10, 0, 0, last_octet)),
            detected_at_micros: at,
            detail: "detail".to_string(),
        }
    }

    #[test]
    fn write_alerts_emits_one_json_line_per_alert() {
        let alerts = vec![
            alert(AlertKind::SynFlood, 2, 42),
            alert(AlertKind::PortScan, 3, 43),
        ];
        let mut out = Vec::new();

        write_alerts(&mut out, alerts).unwrap();

        let text = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);

        let first: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(first["kind"], "SynFlood");
        assert_eq!(first["target"], "10.0.0.2");
        assert_eq!(first["detected_at_micros"], 42);

        let second: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(second["kind"], "PortScan");
        assert_eq!(second["target"], "10.0.0.3");
    }

    // Guards the committed model: a broken file, or one retrained with
    // features this build can't produce, fails here instead of at startup.
    #[test]
    fn built_in_model_loads() {
        let classifier = MlClassifier::from_json(DEFAULT_MODEL).expect("built-in model loads");
        assert!(classifier.training().train_rows > 0);
    }

    #[test]
    fn write_alerts_with_no_alerts_writes_nothing() {
        let mut out = Vec::new();
        write_alerts(&mut out, Vec::new()).unwrap();
        assert!(out.is_empty());
    }
}
