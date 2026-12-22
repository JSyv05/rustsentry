//! On-disk format for the trained ML model. Written by the `train` binary,
//! loaded by `ml_classifier` at startup (week 11). Defined here, next to
//! its consumer, so both sides share one definition.

use linfa_trees::DecisionTree;
use serde::{Deserialize, Serialize};

/// Class labels (binary classification, see DECISIONS.md 12/22/2026).
pub const BENIGN: usize = 0;
pub const ATTACK: usize = 1;

#[derive(Serialize, Deserialize)]
pub struct ModelFile {
    /// Feature names in the column order the tree was trained on.
    /// Inference must build each row in exactly this order, e.g. with
    /// `flow::connection::ConnectionFeatures::value`.
    pub feature_names: Vec<String>,
    pub tree: DecisionTree<f64, usize>,
    pub training: TrainingInfo,
}

/// How the model was produced, so a model file is reproducible and its
/// evaluation numbers travel with it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrainingInfo {
    pub dataset: String,
    pub seed: u64,
    pub max_depth: usize,
    pub test_ratio: f64,
    pub train_rows: usize,
    pub test_rows: usize,
    pub test_metrics: Metrics,
}

/// Binary classification results, with ATTACK as the positive class.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Metrics {
    pub true_positives: u64,
    pub false_positives: u64,
    pub true_negatives: u64,
    pub false_negatives: u64,
}

impl Metrics {
    pub fn from_predictions(predicted: &[usize], actual: &[usize]) -> Self {
        assert_eq!(predicted.len(), actual.len());
        let mut m = Metrics {
            true_positives: 0,
            false_positives: 0,
            true_negatives: 0,
            false_negatives: 0,
        };
        for (&p, &a) in predicted.iter().zip(actual) {
            match (p == ATTACK, a == ATTACK) {
                (true, true) => m.true_positives += 1,
                (true, false) => m.false_positives += 1,
                (false, false) => m.true_negatives += 1,
                (false, true) => m.false_negatives += 1,
            }
        }
        m
    }

    /// Of the flows flagged as attacks, the share that really were.
    pub fn precision(&self) -> f64 {
        ratio(
            self.true_positives,
            self.true_positives + self.false_positives,
        )
    }

    /// Of the real attack flows, the share that were flagged.
    pub fn recall(&self) -> f64 {
        ratio(
            self.true_positives,
            self.true_positives + self.false_negatives,
        )
    }

    pub fn f1(&self) -> f64 {
        let (p, r) = (self.precision(), self.recall());
        if p + r == 0.0 {
            0.0
        } else {
            2.0 * p * r / (p + r)
        }
    }

    pub fn accuracy(&self) -> f64 {
        let correct = self.true_positives + self.true_negatives;
        ratio(
            correct,
            correct + self.false_positives + self.false_negatives,
        )
    }

    /// Of the benign flows, the share wrongly flagged as attacks.
    pub fn false_positive_rate(&self) -> f64 {
        ratio(
            self.false_positives,
            self.false_positives + self.true_negatives,
        )
    }
}

fn ratio(numerator: u64, denominator: u64) -> f64 {
    if denominator == 0 {
        0.0
    } else {
        numerator as f64 / denominator as f64
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use linfa::prelude::*;
    use ndarray::array;

    #[test]
    fn metrics_count_attack_as_positive_class() {
        let predicted = [ATTACK, ATTACK, BENIGN, BENIGN, ATTACK];
        let actual = [ATTACK, BENIGN, BENIGN, ATTACK, ATTACK];
        let m = Metrics::from_predictions(&predicted, &actual);

        assert_eq!(m.true_positives, 2);
        assert_eq!(m.false_positives, 1);
        assert_eq!(m.true_negatives, 1);
        assert_eq!(m.false_negatives, 1);
        assert!((m.precision() - 2.0 / 3.0).abs() < 1e-12);
        assert!((m.recall() - 2.0 / 3.0).abs() < 1e-12);
        assert!((m.f1() - 2.0 / 3.0).abs() < 1e-12);
        assert!((m.accuracy() - 0.6).abs() < 1e-12);
        assert!((m.false_positive_rate() - 0.5).abs() < 1e-12);
    }

    #[test]
    fn metrics_with_no_positives_report_zero_not_nan() {
        let m = Metrics::from_predictions(&[BENIGN, BENIGN], &[BENIGN, BENIGN]);
        assert_eq!(m.precision(), 0.0);
        assert_eq!(m.recall(), 0.0);
        assert_eq!(m.f1(), 0.0);
        assert_eq!(m.accuracy(), 1.0);
    }

    // The model file must survive a save/load round trip unchanged:
    // `train` writes it, `ml_classifier` reads it in another process.
    #[test]
    fn model_file_round_trips_through_json() {
        let records = array![[0.0, 1.0], [0.0, 2.0], [10.0, 1.0], [10.0, 2.0]];
        let targets = array![BENIGN, BENIGN, ATTACK, ATTACK];
        let tree = DecisionTree::params()
            .fit(&Dataset::new(records.clone(), targets))
            .unwrap();
        let model = ModelFile {
            feature_names: vec!["a".into(), "b".into()],
            tree,
            training: TrainingInfo {
                dataset: "toy".into(),
                seed: 1,
                max_depth: 2,
                test_ratio: 0.5,
                train_rows: 4,
                test_rows: 0,
                test_metrics: Metrics::from_predictions(&[], &[]),
            },
        };

        let json = serde_json::to_string(&model).unwrap();
        let loaded: ModelFile = serde_json::from_str(&json).unwrap();

        assert_eq!(loaded.feature_names, model.feature_names);
        assert_eq!(loaded.tree.predict(&records), model.tree.predict(&records));
        assert_eq!(loaded.training.test_metrics, model.training.test_metrics);
    }
}
