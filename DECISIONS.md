# Decisions Log

Track scope calls and their rationale here as you make them — this feeds
directly into your final report's design-decisions section, and gives you
a paper trail since your advisor is on sabbatical during grading.

## Format

- **Date:**
- **Decision:**
- **Why:**
- **Alternatives considered:**

---

- **Date:** Week 1
- **Decision:** Development starts against replayed .pcap files, not live
  capture.
- **Why:** Avoids capture-permission friction on shared dev machines while
  parser/flow/detect logic is still unstable.
- **Alternatives considered:** Live capture from day one — rejected, too much
  early risk tied up in environment setup rather than logic.

---

- **Date:** 08/28/2026 Week 1
- **Decision:** Chose Rust over languages like C and Go
- **Why:** I want to take advantage of Rust's garbage collector to create a
  memory safe program will low runtime overhead.
- **Alternatives considered:** C: rejected, smarter memory management over
  manual menory management. Go: rejected, Rust's garbage collector has the
  advantage of not possibly pausing. Packets/second is an important metric for
  tracking the efficiency of the program.

---

- **Date:** 08/29/2026
- **Decision:** libpcap is a documented system prerequisite, not vendored
- **Why:** This would require building libpcap into the project, unnecessary
- **Alternatives considered:** Vendoring libpcap: rejected, increases scope and
  takes away from current scope

---

- **Date:** Week 1 08/31/2026
- **Decision:** Have the program run as a daemon
- **Why:** For a NIDS to work effectively, it need to constantly run
- **Alternatives considered:** Run as user software: rejected, makes more
  practical sense to run constantly.

---

- **Date:** 09/01/2026
- **Decision:** Daemon-mode implementation (flow-table eviction, signal
  handling, file/syslog logging) is deferred until flow tracking exists (Week
  3+); not building it during Week 1.
- **Why:** Looked into CPU/memory risk for long-running operation. Packet size
  doesn't drive per-packet cost — packet *rate* does, and smaller average packet
  size means a *higher* rate at a given bandwidth (the 4SICS test capture
  averages 88 bytes/packet, which is on the small side). The existing design
  already keeps expensive work off the per-packet path: parsing/flow-update is
  cheap per packet, while threshold/ML checks run periodically over the flow
  table, so cost scales with active-flow count, not raw packets/sec. The real
  long-running risk is unbounded growth of the flow `HashMap` if stale flows are
  never evicted — something a one-shot pcap-replay demo never surfaces, since
  the process just exits when the file ends.
- **Alternatives considered:** Building eviction/signal-handling/logging now:
  rejected, flow tracking (Week 3) doesn't exist yet so there's nothing to
  prune. Ignoring eviction entirely: rejected, would cause unbounded memory
  growth on a real long-running deployment.

---

- **Date:** 09/04/2026
- **Decision:** Advisor approved the project proposal (scope and milestones as
  described in `capstone-plan.md`) — Week 1 sign-off checkpoint complete. Note:
  this covers the proposal specifically; the evaluation methodology (Week 2
  sign-off checkpoint, see `evaluation-methodology.md`) is a separate approval,
  still to be confirmed. (Update: approved 09/29/2026 — see that entry below.)
- **Why:** The plan calls for written sign-off on the proposal while the advisor
  is still available this semester, ahead of sabbatical, so scope can't later be
  disputed with no one to arbitrate.
- **Alternatives considered:** N/A — this is a sign-off record, not a scope
  decision.

---

- **Date:** 09/07/2026
- **Decision:** Added ARP spoofing and DNS tunneling detection as Phase 3
  backlog items, priorities 6 and 7 in `capstone-plan.md` (below the ML
  classifier, TUI, adaptive detection, and Slowloris) — stubbed as
  `crates/detect/src/arp_spoof.rs` and `dns_tunneling.rs`, matching the
  `syn_flood.rs`/`port_scan.rs` pattern. Not committed to building either;
  logging this now so the idea and its cost are on record.
- **Why:** Reviewed for scope bloat before adding. Cost today is ~zero — two
  backlog rows, two `todo!()` stub files, no new dependencies, nothing wired
  into `main.rs`'s detection loop — and their position at the bottom of an
  already-optional, top-down backlog (below Slowloris, which the plan already
  flags as "only attempt if everything above finished early") means they're
  unlikely to be reached at all within 15 weeks. If they ever are built, they're
  heavier than the other backlog items: both need new `parser` dissection work
  (ARP frames are dropped entirely today; DNS query contents aren't parsed at
  all), and ARP spoofing needs IP-to-MAC binding history that doesn't fit
  `flow::SlidingWindowCounters`'s per-flow model. Design call for whenever this
  is picked up: give ARP/DNS their own purpose-built types and parsing functions
  rather than bolting new optional fields onto `PacketSummary` — keeps it scoped
  to what it already represents and leaves the existing, tested TCP/UDP/ICMP
  parsing code untouched, at the cost of the two stub `check()` signatures
  needing to change (already known to be provisional; nothing calls them yet, so
  free to change later).
- **Alternatives considered:** Extending `PacketSummary` with ARP/DNS fields
  directly: rejected for whenever implementation happens — turns a scoped "IP
  packet summary" into a grab-bag of every protocol's leftover fields, and
  forces edits to all four existing struct-literal sites for fields most of them
  don't use. Not adding these to the plan at all: rejected, cost of recording
  the idea now is effectively zero.

---

- **Date:** 09/08/2026
- **Decision:** Added DHCP starvation detection as a Phase 3 backlog item,
  priority 8 in `capstone-plan.md` (below ARP spoofing and DNS tunneling) —
  stubbed as `crates/detect/src/dhcp_starvation.rs`, same pattern as the other
  backlog detectors. Did **not** add brute-force detection, which was considered
  alongside it.
- **Why:** DHCP starvation cleared the same bar ARP/DNS did: it's DoS-style
  (pool exhaustion denies service to legitimate clients), fits the existing
  flow/threshold detection paradigm, and costs ~zero to log now — a backlog row
  and a `todo!()` stub, nothing wired into `main.rs`. Like ARP spoofing, it will
  need new `parser` work (DHCP/BOOTP message parsing over UDP) and MAC-keyed
  state that `flow::SlidingWindowCounters` doesn't have today, since a
  DHCPDISCOVER is sent from 0.0.0.0 and isn't identifiable by its IP-based flow
  key.
- **Alternatives considered:** Brute-force detection (e.g. repeated failed
  SSH/FTP/HTTP auth) — rejected, at least for now. Two reasons, different in
  kind from the ARP/DNS cost-benefit above: (1) it isn't a DoS attack, and
  `capstone-plan.md`'s scope line (which the advisor's 09/04 sign-off covers)
  specifically defines this project as detecting "DoS-style attack patterns" —
  adding it would redefine the thesis, not just extend the backlog under it, and
  that warrants asking the advisor directly rather than logging it unilaterally.
  (2) it doesn't fit the existing detection shape the way ARP/DNS/DHCP do: real
  brute-force detection needs app-layer parsing of auth failure responses,
  generally a separate parser per targeted protocol (SSH, FTP, HTTP, RDP, ...),
  not one more UDP-based message format like DNS/DHCP. A cheap proxy (many short
  connections to one port from one source) is really just port-scan detection
  aimed at a single port, not a real brute-force signature, so it wasn't worth
  stubbing as one.

---

- **Date:** 09/13/2026
- **Decision:** Bumped the workspace Rust edition from 2021 to 2024
  (`Cargo.toml`'s `[workspace.package] edition`). Every crate inherits it via
  `edition.workspace = true`, so this is a single-line, workspace-wide change
  rather than a per-crate edit.
- **Why:** No reason found to stay on 2021 — there's no `rust-toolchain` file or
  documented MSRV anywhere in the repo pinning an older toolchain, and this
  workspace has no external consumers whose edition compatibility would need
  protecting. Verified `cargo build --workspace` and `cargo test --workspace`
  both still pass with no new warnings and no behavior change after the bump
  (current toolchain: rustc 1.98.0, which fully supports edition 2024). Picking
  it up now, this early in the project, is cheaper than migrating later once
  more code exists to touch.
- **Alternatives considered:** Staying on edition 2021 — rejected, no constraint
  (MSRV, external consumer, CI toolchain pin) was found that edition 2024 would
  violate, so there was no offsetting downside to weigh against using the
  current edition.

---

- **Date:** 09/17/2026
- **Decision:** Replay mode keeps deriving "now" from the packet's own embedded
  timestamp (`pkt.timestamp_micros`, as `SlidingWindowCounters` already does in
  `crates/flow/src/lib.rs`). Live/daemon mode will instead need a real wall
  clock (`Instant`/`SystemTime`) ticking on its own, independent of packet
  arrival. Not implemented yet — daemon mode as a whole is still deferred per
  the 09/01/2026 entry; this just settles which time source each mode uses once
  eviction is built.
- **Why:** Replay's packet-timestamp-driven time is deterministic and matches
  the pcap file exactly, so there's no reason to change it for that mode. But it
  breaks down for live capture: if "now" only advances when a packet arrives, a
  quiet/idle period with no traffic never advances time at all, so a stale flow
  would never age out of the flow table — exactly the unbounded-growth risk the
  09/01 entry flagged. A wall-clock tick (e.g. a periodic timer independent of
  the packet-read loop) is the only way to advance time during idle stretches in
  live mode.
- **Alternatives considered:** Using packet timestamps as the sole time source
  in both modes — rejected, doesn't solve idle-period eviction in live mode.
  Using a wall clock in both modes — rejected for replay, since it would make
  replay speed (and thus window/eviction behavior) dependent on how fast the
  file happens to be read rather than the pcap's own timestamps, breaking
  replay's determinism.

---

- **Date:** 09/28/2026
- **Decision:** No code change. Documenting a lab-environment quirk found while
  testing live capture in the Kali/Ubuntu VirtualBox NatNetwork setup: on a
  capture handle that has received zero packets since it was opened, libpcap's
  read timeout (`.timeout(100)` + `.immediate_mode(true)` in
  `crates/capture/src/lib.rs`) does not fire — the read blocks indefinitely
  until the first packet arrives, after which `FrameEvent::Timeout` starts
  firing on schedule as expected. Sending a single ping into the target VM
  unblocked it. Since `tick()`'s 5-second dump/check/evict cadence depends on
  `FrameEvent::Timeout` firing while idle, a fully silent interface never
  reaches Milestone 2's detectors at all until something breaks the silence.
- **Why:** Confirmed the capture config itself is correct (timeout and immediate
  mode are both set) — this is a platform behavior of libpcap on Linux, not a
  bug in `rustsentry`. Not fixing it in code because a real monitored interface
  is essentially never fully silent (background broadcast/ARP traffic alone
  would prime it); this only surfaces on an isolated lab network with nothing
  else running on it. Logged here so the fix isn't rediscovered blind next time,
  and to justify the background traffic note added to
  `evaluation-methodology.md`.
- **Alternatives considered:** Adding an application-level keepalive/tick
  independent of `FrameEvent::Timeout` — rejected for now; it would add a second
  timing path alongside the existing packet-timestamp/wall-clock split (see
  09/17/2026 entry) to solve a problem that a real deployment won't have.
  Revisit only if daemon mode needs to guarantee eviction progress on genuinely
  silent interfaces.

---

- **Date:** 09/29/2026
- **Decision:** Advisor signed off on `evaluation-methodology.md` and
  `capstone-plan.md`, submitted as PDF copies of the versions in the repo as of
  commit `8e91081`. This completes the Week 2 evaluation-methodology checkpoint
  and the Week 8 Milestone 2 scope checkpoint. Milestone 2 itself is complete:
  both detectors were exercised against simulated attacks (`nmap` port scans,
  `hping3` SYN floods) in the lab VMs, with `tcpdump` recording ground truth;
  those captures are still on the VM, pending transfer.
- **Why:** The plan calls for written sign-off at these checkpoints while the
  advisor is still available this semester, ahead of sabbatical. Pinning the
  commit records exactly which version was approved, so any later edits to
  either document are distinguishable from the signed scope.
- **Alternatives considered:** N/A — this is a sign-off record, not a scope
  decision.

---

- **Date:** 09/30/2026
- **Decision:** Advisor approval of ML as a classifier over a message formatter
- **Why:** An ML classifier can detect anomalies in a capture that the
  algorithm alone could not. Proves ML capabilities in detecting anomalies.
- **Alternatives considered:** Using an ML alert triage to summarize the capture
  into a human readable report — rejected for now; it is still a viable option,
  but it alone does not prove that ML is a viable option for anomaly detection
  over the algorithm alone. Advisor wants us to apply ML and AI to the problem
  rather than leveraging it to make a minor part of it work differently.

---

- **Date:** 09/30/2026
- **Decision:** Use Linfa over PyTorch
- **Why:** Linfa is a simpler, more focused ML library that is easier to
  integrate with Rust.
- **Alternatives considered:** Using PyTorch directly — rejected; though I have
  prior knowledge with PyTorch, it would introduce a level of complexity that
  simply using Linfa would fix. Linfa is purely Rust, so integration into the
  project would be easier and less error-prone.

---

- **Date:** 09/30/2026
- **Decision:** Have Professor Singh -> Sharma -> Sinha grade project in that
  order if Darwish is not available
- **Why:** Going in order of preference based on availability and close
  parallels with existing grading procedures.
- **Alternatives considered:** N/A: this is a contingency record. To be
  confirmed and signed off on by the advisor(s).

---

- **Date:** 09/30/2026
- **Decision:** Scope brute force out for now
- **Why:** This project is focused on DoS-style attacks and does not require
  protocol-specific analysis as part of the thesis.
- **Alternatives considered:** Continue with brute force attacks — rejected for
  now; Brute force requires application layer  complexity that the application
  itself would be a better place to handle. This program operates at layers 2-4
  (link, network, transport), and implementing detection at layer 7 (the
  application layer) would constitute creating protocol-specific analyzers,
  which exceeds the current scope of this project. To be discussed more with
  Professor Darwish.

---

- **Date:** 09/30/2026
- **Decision:** Daemon mode and Webhooks added as part of the project. Priority
  set to 3 and 4 respectively. reorders current backlog as of 09/29
- **Why:** Rustsentry is intended to operate on servers, and daemon
  mode/webhooks are important to server deployment.
- **Alternatives considered:** Excluding daemon mode — rejected; daemon mode at
  this point is a low-cost implementation that only requires a clean shutdown
  process given our previous design choices. Excluding webhooks — rejected for
  now; Webhooks provide an easy and low-cost way to incorporate real time
  notifications to a company ecosystem (Slack for example). Decision can be
  changed if webhooks prove to be a security vulnerability or if they actively
  hinder the performance of the program.

---

- **Date:** 10/01/2026
- **Decision:** Implementing syslog alongside webhooks
- **Why:** Lots of SIEM software read off of syslogs, so it provides easy
  integration into that ecosystem. It is a low-cost implementation and it allows
  direct comparison against software out there (Seek, Suricata).
- **Alternatives Considered:** Not using syslogs — rejected; no real reason to
  not include syslogs. Low-cost and helps in demonstration and metrics.

---

- **Date:** 10/01/2026
- **Decision:** Dispatch webhook notifications from a background worker thread
  (fed by a channel, e.g. `std::sync::mpsc`) rather than sending the HTTP
  request synchronously from inside `tick()`.
- **Why:** The webhook's own delivery time (network round-trip to Slack/
  whatever endpoint) is unchanged either way — a background thread doesn't make
  the HTTP call itself faster. What it fixes is a different risk: a synchronous
  `POST` inside `tick()` would block packet capture and detection while waiting
  on that network call, which is exactly the wrong time to stall the pipeline —
  i.e. during a flood, when the detector is both busiest and most needed. Moving
  dispatch off the hot path protects capture/detection throughput regardless of
  how slow or unreliable the webhook endpoint is.
- **Alternatives considered:** Synchronous dispatch in `tick()` — rejected;
  head-of-line blocks detection on an external, untrusted endpoint's response
  time. Pulling in `tokio` plus an async HTTP client — rejected for now; the
  rest of the pipeline is synchronous, and a full async runtime is a heavy
  dependency to add for a single outbound call when a plain worker thread does
  the same job with no architectural change elsewhere. Revisit only if more
  async I/O (e.g. multiple notification backends) makes the runtime cost worth
  it.

---

- **Date:** 10/01/2026
- **Decision:** Not yet decided — how the webhook worker thread should behave
  when its channel backs up (endpoint down or slow): drop the alert, buffer with
  a cap, or retry. Open question, to be settled when the worker thread is
  actually implemented.
- **Why:** Logged now so the question isn't lost before implementation — raised
  while scoping the 10/01/2026 background-thread decision above, but not
  resolved yet.
- **Alternatives considered:** Drop silently — simplest, but an alert is lost
  with no record. Bounded buffer, drop oldest/newest on overflow — bounds
  memory, but still loses alerts under sustained backpressure. Retry with
  backoff — most complete, but risks the same queue buildup if the endpoint
  stays down for a while. No option chosen yet.

---

- **Date:** 10/19/2026
- **Decision:** Backtracked off daemon mode/signal-handling work (the
  `week-10-daemon-mode-ratatui` branch) and returned to `capstone-plan.md`'s
  original Phase 3 priority order. Picking up with the ML classifier (priority 1
  — `linfa`, Weeks 9-11 sub-plan) next, on `week-10-linfa`. Daemon mode
  (priority 3) and webhooks (priority 4) are deferred back to their original
  slots rather than being pulled forward. No code was lost in the backtrack —
  the signal-hook/background-thread work was never committed, so reverting was
  just abandoning that branch's uncommitted changes.
- **Why:** The ML classifier is the advisor's AI requirement and the capstone's
  strongest evaluation/differentiation content — the plan explicitly says to do
  it "before anything else in Phase 3." Jumping ahead to daemon mode/threading
  broke that ordering, and ran into a real architectural problem (signal
  handling can't reliably interrupt a blocked `pcap` read in this environment —
  see the clean-shutdown debugging in this session) that's better solved later,
  deliberately, than rushed now out of order.
- **Alternatives considered:** Finishing daemon mode first since the debugging
  work was already in progress — rejected; the ML requirement is the
  higher-stakes deliverable for the capstone, and daemon mode/webhooks don't
  depend on it, so there's no cost to deferring them back to their planned
  slots.

---

- **Date:** 12/22/2026
- **Decision:** Train the ML classifier on CICIDS2017, using only the
  Friday afternoon captures from its pre-extracted "MachineLearningCSV"
  release: `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv` and
  `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv`. Raw files go under
  `test-data/datasets/` (gitignored).
- **Why:** Time constraints call for the smallest subset of the dataset
  that still covers this project's detectors. Friday afternoon is the
  only day containing both a port scan and a flood-style DoS attack, and
  each file mixes attack and benign traffic, so either one is a
  self-contained labeled set without pulling in another day. Using the
  CSVs instead of the raw PCAPs (tens of GB) keeps the download and
  preprocessing small. Known limitations, to carry into the evaluation
  section of the final report:
  - CICIDS2017 has no true SYN flood. Friday's DDoS is LOIC (largely an
    HTTP flood), so the classifier learns flood-style DoS in general,
    not the half-open-connection signature `syn_flood.rs` targets.
  - The CSVs need cleaning before training: leading whitespace in column
    names, a duplicated `Fwd Header Length` column, and `Infinity`/`NaN`
    values in `Flow Bytes/s` and `Flow Packets/s`.
  - Published work (Engelen et al., 2021) documents labeling and
    flow-construction errors in parts of CICIDS2017; cite it rather than
    have a reviewer raise it.
- **Alternatives considered:** Other CICIDS2017 days — rejected. Tuesday
  is brute force (scoped out, see 09/30/2026 entry); Wednesday's DoS
  attacks are HTTP-layer (Slowloris is a possible later use for the
  Slowloris backlog item); Thursday is web attacks and infiltration.
  Monday (benign only) — held in reserve, only needed if the Friday files
  turn out short on benign examples. CIC-DDoS2019 (same lab, includes a
  real SYN flood class) — deferred; would close the SYN flood gap, but
  adds a second dataset with its own cleaning and format work. NSL-KDD /
  UNSW-NB15 (the plan's other listed options) — not pursued; CICIDS2017's
  port scan and DoS labels map most directly onto the existing detectors.

---

- **Date:** 12/22/2026
- **Decision:** Track flows in two separate tables. The existing
  `flow::SlidingWindowCounters`, keyed on (src_ip, dst_ip, protocol), stays
  unchanged and keeps feeding the rule-based detectors. A new
  connection-level table, keyed on the 5-tuple (src/dst IP and port,
  protocol) and bidirectional, is added solely to produce feature vectors
  for the ML classifier. Both are updated from the same parsed
  `PacketSummary` stream.
- **Why:** The two detector families need different flow definitions. The
  training dataset (CICIDS2017, produced by CICFlowMeter) describes
  traffic as bidirectional per-connection flows, with forward/backward
  statistics (packet-length and inter-arrival-time distributions, header
  lengths, per-flag counts) and FIN/RST/timeout-based flow termination.
  The rule-based detectors instead rely on host-level aggregation: a SYN
  flood collapses into one entry per (src, dst) pair, and
  `port_scan::check` relies on `distinct_dst_ports` accumulating within a
  flow. A separate table lets the ML side match CICFlowMeter's flow
  semantics as closely as practical without changing the tested
  rule-based pipeline. Known cost: the connection table is where a SYN
  flood with randomized/incrementing source ports (`hping3`'s default)
  creates one entry per packet, so it needs its own eviction policy and
  bounded growth — the same unbounded-growth risk raised in the
  09/01/2026 entry.
- **Alternatives considered:** Adding ports to the existing `FlowKey` —
  rejected. It matches the dataset's flow boundaries but not its
  bidirectionality, termination rules, or feature set, so it solves only
  part of the mismatch. It would also break `port_scan::check` (every flow
  would hold exactly one distinct destination port, so the per-source max
  would always be 1), require updating every test that builds a
  `FlowKey`, and turn each packet of a source-port-randomized SYN flood
  into its own entry in the table the rule-based detectors iterate every
  tick. Training only on dataset columns reproducible from the existing
  flow state — not rejected outright, but kept as a fallback: far fewer
  usable features, and the host-level flow definition still wouldn't line
  up with the dataset's per-connection rows.

---

- **Date:** 12/22/2026
- **Decision:** Exclude CICIDS2017's TCP flag-count columns (`FIN`, `SYN`,
  `RST`, `ACK Flag Count`) from ML training. `flow::connection` still
  computes them (its counts are correct), but they aren't fed to the model.
- **Why:** The dataset's flag columns don't record what their names claim.
  Checked against the cleaned Friday data (511,928 rows,
  `scripts/clean_cicids.sql`):
  - No row in any flag column exceeds 1, so they're at best binary, not
    counts.
  - `SYN Flag Count` is 0 for all 128,008 DDoS rows and all 158,930
    PortScan rows — impossible, since every TCP connection and every SYN
    scan probe starts with a SYN.
  - `PSH Flag Count` is set on 158,862 of 158,930 PortScan rows (99.96%),
    though scan probes don't use PSH.
  - In BENIGN rows, `SYN Flag Count` and `Fwd PSH Flags` are both set on
    exactly 13,511 rows, suggesting mislabeled columns or flags read from
    the wrong bits.

  Training on these would teach the model that scans look like "0 SYN,
  1 PSH", while live traffic through `flow::connection` shows the real
  SYN/RST pattern — so live inputs would look nothing like training inputs
  in these columns. Consequence: without flags, the model recognizes scans
  by connection *shape* (one tiny packet each way, near-zero duration),
  which is the same for SYN, connect, FIN, Null, and Xmas scans against a
  closed port. It can still catch common scans but can't tell scan types
  apart. Note also that a per-connection model can't see what actually
  makes a scan a scan — many probes across many ports — which the
  rule-based `port_scan` detector does; useful for the rule-based vs. ML
  comparison. For reference, the PortScan rows are almost entirely one
  packet each way (157,448 of 158,930), split between nmap connect-scan
  probes (`-sT`: 40-byte TCP header, window 29200, ~79k rows) and SYN-scan
  probes (`-sS`: 24-byte header, window 1024, ~78k rows).
- **Alternatives considered:** Keeping the flag columns — rejected; the
  model would learn CICFlowMeter's errors, not real flag behavior.
  Reproducing CICFlowMeter's flag bugs in `flow::connection` so live data
  matches training — rejected; the exact bug isn't documented well enough
  to reproduce reliably, and it would make the live features wrong on
  purpose. Correcting the training data — not possible; the raw per-packet
  flags aren't recoverable from flow-level CSV rows.

---

- **Date:** 12/22/2026
- **Decision:** Match the dataset: count Ethernet padding in
  `flow::connection`'s packet-length features, as CICFlowMeter does.
  `parser::PacketSummary` gains an `eth_padding` field (bytes in the frame
  after the IP packet), kept separate from `payload_len`. Only
  `flow::connection` adds the two together; `payload_len` itself and the
  rule-based detectors' byte counts stay accurate and unchanged.
- **Why:** Frames shorter than Ethernet's 60-byte minimum get padded with
  zero bytes. In the PortScan rows, nmap SYN-scan probes show 2 bytes of
  forward payload and the RST replies 6 bytes, though neither packet
  carries data: 14 (Ethernet) + 20 (IP) + 24 (TCP with MSS option) = 58
  bytes, padded by 2; 14 + 20 + 20 = 54 bytes, padded by 6. CICFlowMeter
  counted the padding. `parser::parse_frame` correctly reports 0 payload
  bytes for the same padded SYN (verified with a hand-built 60-byte
  frame), because `pnet` bounds the IP payload by the IP header's total
  length. So every tiny packet — exactly what scans and floods consist
  of — has different length features live than in training, and length
  features are among the model's most informative inputs.
- **Alternatives considered:** Match the dataset by counting padding in
  `flow::connection` (e.g. also record each packet's frame length and
  derive padded payload from it) — less accurate as a measurement, but
  keeps training and live features consistent, which is what the
  classifier depends on; chosen. Carrying padding as its own
  `PacketSummary` field rather than replacing `payload_len` keeps the
  accurate value available everywhere else; it's a property of every
  Ethernet frame, not a protocol-specific add-on, so it doesn't conflict
  with the 09/07/2026 guidance against bolting protocol fields onto
  `PacketSummary`. Keep accurate lengths and remove
  padding from the training data instead — hard to do correctly, since
  padding varies per packet and the CSVs only hold flow-level totals and
  statistics. Ignore the mismatch — rejected; it would systematically skew
  the features of exactly the traffic the classifier is meant to detect.

---

- **Date:** 12/22/2026
- **Decision:** Keep exact duplicate rows in the training data; don't
  deduplicate before the train/test split.
- **Why:** Duplicates reflect real traffic frequency — scan probes and
  flood packets genuinely do produce identical flows — so removing them
  changes the class balance away from what the capture actually contained
  (PortScan would drop from ~159k rows to ~91k). The weighting effect on
  training is mild here: the duplicates are spread across many small
  groups (the most-repeated PortScan pattern appears only 16 times among
  429,099 distinct rows). Known consequence, to carry into the evaluation
  section: with a random split, identical rows can land in both the
  training and test sets, so the model is partly tested on examples it
  has already seen, and reported precision/recall may be optimistic.
- **Alternatives considered:** Deduplicating before splitting — rejected
  for now; it removes the test-set overlap but also discards real
  frequency information. Group-aware splitting (keep duplicates, but put
  every copy of an identical row on the same side of the split) — not
  chosen yet; it would keep both the frequency information and an honest
  test set, and remains an option if evaluation results look inflated.

---

- **Date:** 12/22/2026
- **Decision:** Defer the `destination_port` decision until training
  begins: train once with it and once without, and compare.
- **Why:** In the PortScan rows, the most frequent patterns differ only in
  destination port (9877, 5850, 49176, ...), because each probe targets a
  different port. A model given the port could learn "these specific
  ports mean PortScan in this capture", which wouldn't generalize to a
  scan on a different network. Whether that actually happens can only be
  measured by training both ways.
- **Alternatives considered:** Dropping it now — rejected; the port may
  still carry legitimate signal (well-known service ports vs. ephemeral
  ports) and the comparison is cheap. Keeping it without checking —
  rejected; the memorization risk is concrete enough to test.

---

- **Date:** 12/22/2026
- **Decision:** Binary classification: benign vs. attack. `BENIGN` rows
  map to the benign class; `DDoS` and `PortScan` both map to attack.
  Classifier detections are emitted as `AlertKind::MlFlagged`.
- **Why:** Simpler and more robust than a three-way split. The rule-based
  detectors already say *which* attack is happening; the ML classifier's
  job in this project is to show whether a learned model can tell attack
  traffic from benign traffic, which is also the cleaner comparison for
  the rule-based vs. ML evaluation. It also sidesteps the dataset's gaps
  between its attack labels and this project's detectors (its "DDoS" is
  largely an HTTP flood, not the SYN flood `syn_flood.rs` targets).
- **Alternatives considered:** Three classes (BENIGN / DDoS / PortScan) —
  rejected; it would tell an operator which attack the model thinks it
  is, but ties the model to CICIDS's attack categories, which don't map
  cleanly onto this project's detectors.

---

- **Date:** 12/22/2026
- **Decision:** Model training lives in its own binary, separate from the
  `rustsentry` detector binary. It reads
  `test-data/datasets/cleaned/friday_features.csv` (produced by
  `scripts/clean_cicids.sql`), trains with `linfa`, and writes the trained
  model to a file that `detect::ml_classifier` loads at startup.
- **Why:** Training is an offline, occasional step with different
  dependencies (CSV loading, train/test splitting, evaluation metrics)
  from the live pipeline. Keeping it out of `rustsentry` means the
  detector binary doesn't carry training code, and retraining doesn't
  touch the capture path.
- **Alternatives considered:** A `--train` mode inside `rustsentry` —
  rejected; mixes an offline batch job into a long-running capture tool.
  Training in Python and exporting the model — rejected per the
  09/30/2026 `linfa` decision.

---

- **Date:** 12/22/2026
- **Decision:** Reproduce CICFlowMeter's first-packet double count in
  `flow::connection`, and keep both `packet_length_mean` and
  `average_packet_size` as features. CICFlowMeter adds each flow's first
  packet to its *overall* packet-length statistics twice; the connection
  table now does the same for `min_packet_length`, `max_packet_length`,
  `packet_length_mean`, `packet_length_std`, `packet_length_variance`,
  and `average_packet_size`.
- **Why:** The two features were going to be merged on the assumption
  they're identical — true in the original Rust code, but they differ in
  495,917 of 511,928 rows of the cleaned data. One-packet-each-way flows
  show why: for a SYN-scan probe (2 bytes) and its RST reply (6 bytes),
  the dataset has `packet_length_mean` 3.33 and `packet_length_std` 2.31
  (mean and sample std of {2, 2, 6}) and `average_packet_size` 5.0
  ((2 + 2 + 6) / 2 — the inflated sum divided by the real packet count),
  where the correct mean is 4.0. Verified across the whole cleaned
  dataset: `average_packet_size` × n equals `packet_length_mean` × (n + 1)
  in every row. The direction-specific length columns are correct (their
  means equal total length / packet count in all rows), and `Flow
  Bytes/s` and `Flow Packets/s` use the real totals, so those stay
  computed normally. Same reasoning as the Ethernet padding entry: live
  features must match the training data, even where the training data is
  wrong. With the bug reproduced, the two features carry different values
  again, so neither is redundant.
- **Alternatives considered:** Reproducing the bug but still dropping
  `packet_length_mean` — rejected; once both match the dataset they're
  distinct (though highly correlated) inputs, and a decision tree handles
  correlated features fine. Dropping all six overall-length features and
  relying on the correct forward/backward ones — rejected; discards
  information the fix makes usable.

---

- **Date:** 12/22/2026
- **Decision:** The port scan detector only counts a packet's destination
  port toward `distinct_dst_ports` when the packet looks like a request,
  decided per protocol in `SlidingWindowCounters::record`:
  - **TCP:** only packets without ACK — connection-opening SYNs (`nmap
    -sS`/`-sT` probes) and FIN/Null/Xmas probes. Skips SYN-ACKs and all
    established traffic.
  - **UDP:** only packets to destination ports below 1024.
  - **Anything else:** never counted.
- **Why:** Replaying the 4SICS capture with the ML classifier wired in
  showed 1,187 port scan alerts, 1,185 of them for `10.10.10.10` — an
  S7comm server answering clients on port 102. The detector counted every
  packet's destination port, so the server's replies, which go to each
  client's random source port, looked like probes to many ports. After
  this change the same replay produces 0 port scan alerts. UDP has no
  handshake, so flags can't separate requests from replies; but requests
  go to service ports while replies go back to high ephemeral client
  ports, so a below-1024 rule keeps busy UDP servers (DNS, NTP, syslog)
  from looking like scanners while still catching UDP scans of the common
  service ports. Regression tests in `port_scan.rs` cover server SYN-ACKs
  and UDP server replies (both fail without this rule), plus SYN, FIN, and
  UDP scans.
- **Alternatives considered:** Counting only SYN packets — rejected; still
  counted servers' SYN-ACKs (SYN flag set), dropped UDP scan detection
  entirely, and missed FIN/Null/Xmas scans. Counting all UDP — rejected;
  brings back the server false positive for UDP services. Known gaps,
  accepted: UDP scans of ports at or above 1024 aren't counted; TCP ACK
  scans (`nmap -sA`) aren't counted, since their probes carry ACK; and the
  detector still takes the per-flow maximum, so a scan spread across many
  hosts is undercounted (noted earlier, not addressed here).

---

- **Date:** 12/22/2026
- **Decision:** Suppress repeat alerts with a cooldown: once an alert of a
  given kind has been emitted for a given target, further alerts with the
  same (kind, target) are dropped until `alert_cooldown_secs` (default 60,
  in `config/thresholds.toml`) has passed. Implemented once, as
  `detect::cooldown::AlertCooldown`, and applied in `cli`'s `tick()` to the
  combined output of every detector — `syn_flood`, `port_scan`, and the ML
  classifier — including the final batch at end of replay. The detectors'
  `check()`/`classify()` functions stay stateless.
- **Why:** Detectors re-evaluate their whole window every tick, so a
  source that stays over a threshold was re-alerted every 5 seconds for as
  long as the attack lasted (part of why the 4SICS replay produced 1,187
  port scan alerts before the 12/22 counting fix). That inflates alert
  counts and false-positive numbers in the evaluation without adding
  information. A cooldown still re-alerts periodically during a long
  attack, so an ongoing attack stays visible. Keeping suppression in one
  shared filter gives every detector identical behavior and keeps each
  detector testable as a pure function of its input. Keyed on (kind,
  target), so a port scan and a SYN flood from the same host are reported
  independently. Uses the pipeline's `now_micros` (packet time in replay,
  wall clock live, per the 09/17/2026 entry), so replays stay
  deterministic. Entries older than the cooldown are dropped on each call,
  so its memory is bounded by the number of currently-alerting sources.
  `alert_cooldown_secs` has a serde default, so config files written
  before the setting existed still load. Verified on the 4SICS replay:
  consecutive ML alerts for the same source are never closer than 60.0 s.
  Evaluation consequence: alert counts now measure cooldown windows
  containing an attack, not ticks; detection latency should be measured
  from the *first* alert per attack, which the cooldown never delays.
- **Alternatives considered:** Alert only on state change (once when a source
  crosses the threshold, silent until it drops below and crosses again) —
  rejected; fewest alerts, but gives no sign during a long attack that
  it's still happening. State change plus an "attack ended" alert —
  rejected for now; useful for measuring attack duration, but needs more
  state and a new alert type. Suppression inside each detector — rejected;
  duplicates the logic three times and makes the detectors stateful and
  harder to test.

---

- **Date:** 12/22/2026
- **Decision:** Ship a default ML model with `rustsentry`. The model
  trained with the default settings (`models/decision_tree.json`: seed 42,
  max depth 12, all 39 model features) is committed to the repo and
  compiled into the binary with `include_str!`. At startup the classifier
  is loaded from, in order: `--model <path>`, then
  `/etc/rustsentry/model.json` if it exists, then the built-in copy. A new
  `--no-ml` flag runs only the rule-based detectors.
- **Why:** Before this, ML detection only ran when `--model` was passed,
  and producing a model meant downloading CICIDS2017, running
  `scripts/clean_cicids.sql`, and running `rustsentry-train` first — too
  much setup for anyone demoing or grading the project. This layering is
  the same one `load_config` already uses for `thresholds.toml` (explicit
  path, system path, built-in default), so the two behave consistently.
  Committing the model (~39 KB) also makes the evaluation reproducible:
  the numbers in the report come from one specific, version-controlled
  model whose training settings and test metrics are stored inside it.
  `.gitignore` gets an exception (`!models/decision_tree.json`), since
  `*.json` would otherwise exclude it. `--no-ml` supports the rule-based
  vs. ML comparison, now that ML is on by default. A test in `cli` loads
  the built-in model, so a corrupt or mismatched committed model fails
  the test suite rather than at startup. Startup logs which source the
  model came from, plus its seed and test F1/FPR.
- **Alternatives considered:** Embedding only — rejected; swapping models
  would always require a rebuild. System path only — rejected; nothing
  works out of the box until someone installs a model file. Known
  trade-off of embedding: after retraining, the built-in copy only updates
  on the next build, so a stale binary keeps the old model; the startup
  log line identifies which model is in use.

---

- **Date:** 12/22/2026
- **Decision:** The ML classifier emits at most one `MlFlagged` alert per
  source host per tick. Each tick, every finished connection is classified,
  the ones predicted as attack are grouped by their initiator IP (the host
  that sent the first packet), and each group becomes one alert. The alert
  names the initiator and reports how many of its finished connections
  were flagged out of how many it had, plus how many distinct destination
  hosts and ports they touched. These alerts then go through the same
  cooldown as the rule-based ones.
- **Why:** A flood or scan finishes thousands of connections per tick;
  one alert per connection would bury the operator. Grouping by initiator
  points at the host to act on, and the counts give a quick sense of
  shape: many ports on one host looks like a scan, while many connections
  to one port looks like a flood. The initiator is reliable because the
  connection table records who opened each connection, unlike the
  normalized 5-tuple key.
- **Alternatives considered:** One alert per flagged connection — rejected
  as unreadable under attack. Group by destination (victim) — would give
  one alert for a distributed attack instead of one per attacker, but it
  hides who is attacking and would merge unrelated scanners into one
  alert. Known trade-off of grouping by source: a DDoS from N hosts
  produces up to N alerts per cooldown period. The grouping is a single
  key in `ml_classifier.rs`, so it is easy to change if this becomes a
  problem.

---

- **Date:** 12/22/2026
- **Decision:** Keep `destination_port` as a model feature. This closes
  the deferred `destination_port` entry above.
- **Why:** Trained both ways with the same seed and split (default
  settings, max depth 12). With `destination_port`: F1 0.9994, false
  positive rate 0.10%, DDoS caught 99.94%, PortScan caught 99.96%. Without
  it: F1 0.9993, false positive rate 0.11%, DDoS 99.92%, PortScan 99.95%.
  The difference is noise, so the concern that the model would just
  memorize the victim's port (80 for the DDoS) didn't materialize; the top
  features are size and timing (`packet_length_mean`,
  `total_length_fwd_packets`, `flow_duration`), not the port. With no
  measurable cost either way, keeping it avoids an extra special case in
  the feature list.
- **Alternatives considered:** Drop it — reasonable, and the right call if
  later validation on our own captures shows port-specific false
  positives. Re-running the comparison takes one command:
  `cargo run --release -p train -- --without destination_port`.

---

- **Date:** 12/22/2026
- **Decision:** Finish connections after 30 seconds without traffic (idle
  timeout), in addition to CICFlowMeter's 120 second flow timeout, and cap
  the connection table at 100,000 connections, evicting the least
  recently active one when full. This is a deliberate departure from how
  the training data was generated: CICFlowMeter has no idle timeout.
- **Why:** Memory. A SYN flood with randomized source ports creates a new
  connection for every packet, and none of them ever send a FIN or RST.
  With only the 120 second timeout, every one of those connections would
  stay in memory for two minutes. The idle timeout clears them out much
  sooner, and the cap guarantees a ceiling no matter what. It also gets
  dead connections to the classifier sooner, so alerts arrive faster.
- **Alternatives considered:** Match CICFlowMeter exactly (120 seconds
  only) — rejected; memory would be unbounded under exactly the attacks
  we're trying to detect. Known trade-off: a long-lived benign connection
  with a quiet gap over 30 seconds (an idle SSH session, keep-alive HTTP)
  is split into multiple connections, where the dataset would have kept
  it whole. The pieces have feature values the model never saw in
  training, which could cause false positives. The three values are
  constants in `crates/cli/src/main.rs` for now and are candidates for
  `config/thresholds.toml` once they've been tuned against real captures.
