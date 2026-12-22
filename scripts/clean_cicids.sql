-- Cleans the CICIDS2017 Friday afternoon CSVs for ML training.
-- See DECISIONS.md (12/22/2026) for the dataset choice.
--
-- Run from the repo root:
--   mkdir -p test-data/datasets/cleaned
--   duckdb < scripts/clean_cicids.sql
--
-- Cleaning rules:
-- - Zero-duration flows have Infinity/NaN in Flow Bytes/s and Flow
--   Packets/s; set to 0, matching flow::connection's per-second features.
-- - Drop the duplicated "Fwd Header Length" column (identical values).
-- - Drop rows with a negative Flow Duration or negative IAT minimum:
--   timestamp errors in the original capture. flow::connection clamps
--   IATs at 0, so these values can never occur in live data.
-- - Exact duplicate rows are kept; deduplicating is a train/test split
--   decision, not cleaning.

CREATE VIEW raw AS
SELECT * EXCLUDE ("Fwd Header Length_1")
FROM read_csv([
    'test-data/datasets/MachineLearningCVE/Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv',
    'test-data/datasets/MachineLearningCVE/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv'
], filename = true);

CREATE TABLE clean AS
SELECT
    * EXCLUDE (filename, "Flow Bytes/s", "Flow Packets/s", Label),
    CASE WHEN isinf("Flow Bytes/s") OR isnan("Flow Bytes/s") THEN 0
         ELSE "Flow Bytes/s" END AS "Flow Bytes/s",
    CASE WHEN isinf("Flow Packets/s") OR isnan("Flow Packets/s") THEN 0
         ELSE "Flow Packets/s" END AS "Flow Packets/s",
    trim(Label) AS Label,
    parse_filename(filename) AS source_file
FROM raw
WHERE "Flow Duration" >= 0
  AND "Flow IAT Min" >= 0
  AND "Fwd IAT Min" >= 0
  AND "Bwd IAT Min" >= 0;

-- Every remaining column, cleaned.
COPY clean TO 'test-data/datasets/cleaned/friday_clean.csv' (HEADER);

-- Only the 43 features flow::connection::ConnectionFeatures produces, named
-- and ordered like its fields, so training and live inference line up.
COPY (
    SELECT
        "Destination Port"            AS destination_port,
        "Flow Duration"               AS flow_duration,
        "Total Fwd Packets"           AS total_fwd_packets,
        "Total Backward Packets"      AS total_bwd_packets,
        "Total Length of Fwd Packets" AS total_length_fwd_packets,
        "Total Length of Bwd Packets" AS total_length_bwd_packets,
        "Fwd Packet Length Max"       AS fwd_packet_length_max,
        "Fwd Packet Length Min"       AS fwd_packet_length_min,
        "Fwd Packet Length Mean"      AS fwd_packet_length_mean,
        "Fwd Packet Length Std"       AS fwd_packet_length_std,
        "Bwd Packet Length Max"       AS bwd_packet_length_max,
        "Bwd Packet Length Min"       AS bwd_packet_length_min,
        "Bwd Packet Length Mean"      AS bwd_packet_length_mean,
        "Bwd Packet Length Std"       AS bwd_packet_length_std,
        "Flow Bytes/s"                AS flow_bytes_per_sec,
        "Flow Packets/s"              AS flow_packets_per_sec,
        "Flow IAT Mean"               AS flow_iat_mean,
        "Flow IAT Std"                AS flow_iat_std,
        "Flow IAT Max"                AS flow_iat_max,
        "Flow IAT Min"                AS flow_iat_min,
        "Fwd IAT Total"               AS fwd_iat_total,
        "Fwd IAT Mean"                AS fwd_iat_mean,
        "Fwd IAT Std"                 AS fwd_iat_std,
        "Fwd IAT Max"                 AS fwd_iat_max,
        "Fwd IAT Min"                 AS fwd_iat_min,
        "Bwd IAT Total"               AS bwd_iat_total,
        "Bwd IAT Mean"                AS bwd_iat_mean,
        "Bwd IAT Std"                 AS bwd_iat_std,
        "Bwd IAT Max"                 AS bwd_iat_max,
        "Bwd IAT Min"                 AS bwd_iat_min,
        "Fwd Packets/s"               AS fwd_packets_per_sec,
        "Bwd Packets/s"               AS bwd_packets_per_sec,
        "Min Packet Length"           AS min_packet_length,
        "Max Packet Length"           AS max_packet_length,
        "Packet Length Mean"          AS packet_length_mean,
        "Packet Length Std"           AS packet_length_std,
        "Packet Length Variance"      AS packet_length_variance,
        "FIN Flag Count"              AS fin_flag_count,
        "SYN Flag Count"              AS syn_flag_count,
        "RST Flag Count"              AS rst_flag_count,
        "ACK Flag Count"              AS ack_flag_count,
        "Down/Up Ratio"               AS down_up_ratio,
        "Average Packet Size"         AS average_packet_size,
        Label                         AS label
    FROM clean
) TO 'test-data/datasets/cleaned/friday_features.csv' (HEADER);
