//! Offline training for the ML classifier (weeks 9-10 in the capstone
//! plan; see DECISIONS.md, 12/22/2026). Not part of the live pipeline.
//!
//! Reads the cleaned CICIDS2017 features (`scripts/clean_cicids.sql`),
//! trains a binary benign/attack decision tree, evaluates it on a held-out
//! test split, and writes a `detect::model::ModelFile` for `rustsentry` to
//! load.

use anyhow::{Context, bail};
use clap::Parser;
use detect::model::{ATTACK, BENIGN, Metrics, ModelFile, TrainingInfo};
use flow::connection::MODEL_FEATURES;
use linfa::prelude::*;
use linfa_trees::DecisionTree;
use ndarray::{Array1, Array2, Axis};
use rand::SeedableRng;
use rand::rngs::StdRng;
use rand::seq::SliceRandom;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

#[derive(Parser, Debug)]
#[command(version, about = "Train RustSentry's ML classifier", long_about = None)]
struct Args {
    /// Cleaned feature CSV produced by scripts/clean_cicids.sql.
    #[arg(long, default_value = "test-data/datasets/cleaned/friday_features.csv")]
    data: PathBuf,

    /// Where to write the trained model.
    #[arg(long, default_value = "models/decision_tree.json")]
    out: PathBuf,

    /// Maximum tree depth. Deeper trees fit the training data more closely
    /// but risk memorizing it, and are harder to explain.
    #[arg(long, default_value_t = 12)]
    max_depth: usize,

    /// Share of each class held out for testing.
    #[arg(long, default_value_t = 0.2)]
    test_ratio: f64,

    /// Seed for the train/test shuffle, so results are reproducible.
    #[arg(long, default_value_t = 42)]
    seed: u64,

    /// Leave a feature out of training (repeatable), e.g.
    /// `--without destination_port`.
    #[arg(long, value_name = "FEATURE")]
    without: Vec<String>,

    /// Also write the tree as a LaTeX/TikZ diagram (for the report).
    #[arg(long, value_name = "PATH")]
    tikz: Option<PathBuf>,
}

/// Rows loaded from the CSV: features in `feature_names` order, the 0/1
/// training target, and the original label (BENIGN/DDoS/PortScan) for
/// per-attack reporting.
struct Data {
    feature_names: Vec<String>,
    records: Array2<f64>,
    targets: Array1<usize>,
    labels: Vec<String>,
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    if !(0.0..1.0).contains(&args.test_ratio) || args.test_ratio == 0.0 {
        bail!("--test-ratio must be between 0 and 1");
    }

    let feature_names = select_features(&args.without)?;
    println!(
        "Loading {} ({} features)...",
        args.data.display(),
        feature_names.len()
    );
    let data = load(&args.data, feature_names)?;
    println!("  {} rows", data.records.nrows());
    for (label, count) in count_labels(data.labels.iter()) {
        println!("    {label:<10} {count}");
    }

    let (train_idx, test_idx) = stratified_split(&data.targets, args.test_ratio, args.seed);
    let train = Dataset::new(
        data.records.select(Axis(0), &train_idx),
        data.targets.select(Axis(0), &train_idx),
    )
    .with_feature_names(data.feature_names.clone());
    let test_records = data.records.select(Axis(0), &test_idx);
    let test_targets = data.targets.select(Axis(0), &test_idx);
    println!(
        "Split: {} train / {} test (seed {})",
        train_idx.len(),
        test_idx.len(),
        args.seed
    );

    println!("Training decision tree (max depth {})...", args.max_depth);
    let tree = DecisionTree::params()
        .max_depth(Some(args.max_depth))
        .fit(&train)
        .context("training decision tree")?;

    let predicted = tree.predict(&test_records);
    let metrics = Metrics::from_predictions(
        predicted.as_slice().expect("contiguous predictions"),
        test_targets.as_slice().expect("contiguous targets"),
    );
    report(&metrics, &predicted, &test_idx, &data.labels);
    report_importance(&tree, &data.feature_names);

    if let Some(path) = &args.tikz {
        create_parent(path)?;
        fs::write(path, tree.export_to_tikz().with_legend().to_string())
            .with_context(|| format!("writing {}", path.display()))?;
        println!("Wrote tree diagram to {}", path.display());
    }

    let model = ModelFile {
        feature_names: data.feature_names,
        tree,
        training: TrainingInfo {
            dataset: args.data.display().to_string(),
            seed: args.seed,
            max_depth: args.max_depth,
            test_ratio: args.test_ratio,
            train_rows: train_idx.len(),
            test_rows: test_idx.len(),
            test_metrics: metrics,
        },
    };
    create_parent(&args.out)?;
    let mut out = BufWriter::new(
        File::create(&args.out).with_context(|| format!("creating {}", args.out.display()))?,
    );
    serde_json::to_writer(&mut out, &model).context("serializing model")?;
    out.flush()?;
    println!("Wrote model to {}", args.out.display());
    Ok(())
}

/// `MODEL_FEATURES` minus anything passed with `--without`.
fn select_features(without: &[String]) -> anyhow::Result<Vec<String>> {
    for name in without {
        if !MODEL_FEATURES.contains(&name.as_str()) {
            bail!("--without {name}: not a model feature");
        }
    }
    Ok(MODEL_FEATURES
        .iter()
        .filter(|name| !without.iter().any(|w| w == *name))
        .map(|name| name.to_string())
        .collect())
}

/// Reads the CSV, picking feature columns *by name* so a column-order
/// mismatch fails loudly instead of silently training on the wrong data.
fn load(path: &Path, feature_names: Vec<String>) -> anyhow::Result<Data> {
    let mut reader =
        csv::Reader::from_path(path).with_context(|| format!("opening {}", path.display()))?;
    let headers = reader.headers()?.clone();
    let column = |name: &str| {
        headers
            .iter()
            .position(|h| h == name)
            .with_context(|| format!("column `{name}` not found in {}", path.display()))
    };
    let feature_cols = feature_names
        .iter()
        .map(|name| column(name))
        .collect::<anyhow::Result<Vec<_>>>()?;
    let label_col = column("label")?;

    let mut values = Vec::new();
    let mut targets = Vec::new();
    let mut labels = Vec::new();
    let mut record = csv::StringRecord::new();
    let mut row = 0usize;
    while reader.read_record(&mut record)? {
        row += 1;
        for (&col, name) in feature_cols.iter().zip(&feature_names) {
            let value: f64 = record[col]
                .parse()
                .with_context(|| format!("row {row}, column `{name}`: {:?}", &record[col]))?;
            if !value.is_finite() {
                bail!("row {row}, column `{name}`: {value} (rerun the cleaning script?)");
            }
            values.push(value);
        }
        let label = record[label_col].to_string();
        targets.push(if label == "BENIGN" { BENIGN } else { ATTACK });
        labels.push(label);
    }
    if row == 0 {
        bail!("{} has no data rows", path.display());
    }

    let records = Array2::from_shape_vec((row, feature_names.len()), values)?;
    Ok(Data {
        feature_names,
        records,
        targets: Array1::from(targets),
        labels,
    })
}

/// Shuffles each class separately and holds out `test_ratio` of each, so
/// the test set keeps the same benign/attack proportions as the whole.
fn stratified_split(
    targets: &Array1<usize>,
    test_ratio: f64,
    seed: u64,
) -> (Vec<usize>, Vec<usize>) {
    let mut rng = StdRng::seed_from_u64(seed);
    let (mut train, mut test) = (Vec::new(), Vec::new());
    for class in [BENIGN, ATTACK] {
        let mut idx: Vec<usize> = (0..targets.len())
            .filter(|&i| targets[i] == class)
            .collect();
        idx.shuffle(&mut rng);
        let n_test = (idx.len() as f64 * test_ratio).round() as usize;
        test.extend_from_slice(&idx[..n_test]);
        train.extend_from_slice(&idx[n_test..]);
    }
    // Interleave the classes again; order within each set doesn't matter
    // for a decision tree, but a sorted order is easier to reason about.
    train.sort_unstable();
    test.sort_unstable();
    (train, test)
}

fn count_labels<'a>(labels: impl Iterator<Item = &'a String>) -> BTreeMap<&'a str, usize> {
    let mut counts = BTreeMap::new();
    for label in labels {
        *counts.entry(label.as_str()).or_insert(0) += 1;
    }
    counts
}

fn report(metrics: &Metrics, predicted: &Array1<usize>, test_idx: &[usize], labels: &[String]) {
    println!("\nTest set results (attack = positive class):");
    println!(
        "  TP {}  FP {}  TN {}  FN {}",
        metrics.true_positives,
        metrics.false_positives,
        metrics.true_negatives,
        metrics.false_negatives
    );
    println!("  accuracy            {:.4}", metrics.accuracy());
    println!("  precision           {:.4}", metrics.precision());
    println!("  recall              {:.4}", metrics.recall());
    println!("  F1                  {:.4}", metrics.f1());
    println!("  false positive rate {:.4}", metrics.false_positive_rate());

    // Per original label: how often each attack type was caught, and how
    // often benign traffic was wrongly flagged.
    let mut flagged: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    for (&i, &p) in test_idx.iter().zip(predicted) {
        let entry = flagged.entry(labels[i].as_str()).or_insert((0, 0));
        entry.1 += 1;
        if p == ATTACK {
            entry.0 += 1;
        }
    }
    println!("  flagged as attack, by original label:");
    for (label, (hit, total)) in flagged {
        println!(
            "    {label:<10} {hit:>7} / {total:<7} ({:.2}%)",
            100.0 * hit as f64 / total as f64
        );
    }
}

fn report_importance(tree: &DecisionTree<f64, usize>, feature_names: &[String]) {
    let mut ranked: Vec<(&String, f64)> = feature_names
        .iter()
        .zip(tree.feature_importance())
        .filter(|(_, importance)| *importance > 0.0)
        .collect();
    ranked.sort_by(|a, b| b.1.total_cmp(&a.1));
    println!(
        "\nFeature importance (tree depth {}, top 10 of {} used):",
        tree.max_depth(),
        ranked.len()
    );
    for (name, importance) in ranked.iter().take(10) {
        println!("  {name:<26} {importance:.4}");
    }
}

fn create_parent(path: &Path) -> anyhow::Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    }
    Ok(())
}
