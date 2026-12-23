# rustsentry

A Rust network anomaly detector: captures live traffic (or replays .pcap
files) and flags DoS-style attack patterns — SYN floods and port scans —
using two complementary approaches:

- **Rule-based detectors** over sliding-window, per-host flow counters.
- **An ML classifier** (a `linfa` decision tree trained on CICIDS2017) that
  labels each finished connection as benign or attack.

See `capstone-plan.md` for the full 15-week milestone plan,
`evaluation-methodology.md` for how detection performance is measured,
and `DECISIONS.md` for the running log of scope and design decisions.

## Workspace layout

- `crates/capture` — live pcap capture + offline .pcap replay
- `crates/parser` — Ethernet/IP/TCP/UDP/ICMP dissection
- `crates/flow` — flow tracking: sliding-window host counters for the
  rule-based detectors, and a per-connection table (`flow::connection`)
  that produces the ML classifier's features
- `crates/detect` — rule-based detectors (`syn_flood`, `port_scan`), the ML
  classifier (`ml_classifier`), the model file format (`model`), and alert
  cooldown (`cooldown`)
- `crates/cli` — the `rustsentry` binary; wires the pipeline together
- `crates/train` — the `rustsentry-train` binary; trains the ML model offline
- `config/thresholds.toml` — tunable detector thresholds and alert cooldown
- `models/decision_tree.json` — the default trained model, compiled into
  `rustsentry`
- `scripts/clean_cicids.sql` — DuckDB script that cleans the training data
- `test-data/pcaps/` — sample captures for tests/eval (gitignored)
- `test-data/datasets/` — raw and cleaned training data (gitignored)

## Prerequisites

Building requires the libpcap development headers:

- Debian/Ubuntu: `sudo apt install libpcap-dev`
- Fedora/RHEL:   `sudo dnf install libpcap-devel`
- macOS:         `brew install libpcap` (usually already present via Xcode CLT)

(Running a prebuilt binary only needs the libpcap runtime library, which
ships as part of most Linux distros by default.)

Retraining the model (optional) also needs [DuckDB](https://duckdb.org/)
for the cleaning script.

## Getting started

``` bash
cargo build --release

# Replay a capture
cargo run --release --bin rustsentry -- path/to/capture.pcap

# Capture live (default device, or a named one)
cargo run --release --bin rustsentry -- --live
cargo run --release --bin rustsentry -- --live=eth0

# List capture devices
cargo run --release --bin rustsentry -- --list-devices
```

Alerts are written to stdout as JSON lines, one per alert; pass
`--alert-log <path>` to append them to a file instead. Logs go to stderr;
set `RUST_LOG=rustsentry=debug` for per-tick flow-table and connection
detail.

Note: live capture requires elevated permissions (`sudo setcap
cap_net_raw,cap_net_admin=eip target/release/rustsentry` on Linux, or run
as root).

### Options

| Option | Effect |
| --- | --- |
| `<PATH_TO_PCAP>` | Replay a capture file |
| `--live[=DEVICE]` | Capture live traffic |
| `--list-devices` | List capture devices and exit |
| `--config <path>` | Thresholds file; defaults to `/etc/rustsentry/thresholds.toml` if present, else the built-in `config/thresholds.toml` |
| `--alert-log <path>` | Append alerts to a file instead of stdout |
| `--model <path>` | ML model file; defaults to `/etc/rustsentry/model.json` if present, else the built-in model |
| `--no-ml` | Disable the ML classifier; run only the rule-based detectors |

Repeat alerts of the same kind for the same target are suppressed for
`alert_cooldown_secs` (60 s by default, in `config/thresholds.toml`).

## AI component (advisor requirement)

The ML classifier runs by default using the model built into the binary,
so no setup is needed. It classifies every finished connection as benign
or attack and emits one `MlFlagged` alert per source host per tick.

### Retraining the model

1. Download the CICIDS2017 "MachineLearningCSV" files and extract them so
   the Friday afternoon CSVs are at
   `test-data/datasets/MachineLearningCVE/Friday-WorkingHours-Afternoon-*.csv`.
2. Clean them (writes to `test-data/datasets/cleaned/`):

   ``` bash
   mkdir -p test-data/datasets/cleaned
   duckdb < scripts/clean_cicids.sql
   ```

3. Train (writes `models/decision_tree.json` and prints test-set metrics
   and feature importance):

   ``` bash
   cargo run --release -p train
   ```

   Useful options: `--max-depth <n>`, `--seed <n>`, `--test-ratio <r>`,
   `--without <feature>` (repeatable), `--out <path>`, and
   `--tikz <path>` to export the tree as a LaTeX diagram. Run from the
   repo root; the default paths are relative to it.

4. Use it with `rustsentry --model models/decision_tree.json`, or rebuild
   `rustsentry` to make it the new built-in default. Commit the updated
   `models/decision_tree.json` if it should become the project's default.

Dataset choices, cleaning rules, and known dataset issues (incorrect flag
columns, Ethernet padding, the first-packet double count) are documented
in `DECISIONS.md`.

Licensed under either of Apache License, Version 2.0 or MIT license at your
option.
