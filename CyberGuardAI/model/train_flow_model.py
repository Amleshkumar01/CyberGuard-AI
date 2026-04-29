"""
Train flow-based model with CICIDS/NSL-KDD style datasets.

Example:
    ../venv/bin/python model/train_flow_model.py --data /path/to/flows.csv --label-col label
"""

import argparse
import os

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report
from sklearn.model_selection import train_test_split

FEATURE_ORDER = [
    "total_packets",
    "total_bytes",
    "flow_duration",
    "packets_per_second",
    "bytes_per_second",
    "avg_packet_size",
    "min_packet_size",
    "max_packet_size",
    "std_packet_size",
    "syn_count",
    "ack_count",
    "rst_count",
    "fin_count",
    "psh_count",
    "urg_count",
    "syn_ack_ratio",
    "unique_dst_ports",
    "inter_arrival_time_avg",
    "inter_arrival_time_std",
    "inter_arrival_time_min",
    "inter_arrival_time_max",
    "protocol",
    "src_port",
    "dst_port",
]


def normalize_label(val) -> str:
    text = str(val).strip().lower()
    if text in ("normal", "benign", "0", "0.0"):
        return "normal"
    return "attack"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--data", required=True, help="CSV dataset path")
    parser.add_argument("--label-col", default="label")
    parser.add_argument("--output", default=os.path.join("model", "attack_model.pkl"))
    args = parser.parse_args()

    df = pd.read_csv(args.data)
    missing = [c for c in FEATURE_ORDER + [args.label_col] if c not in df.columns]
    if missing:
        raise ValueError(f"Missing required columns: {missing}")

    X = df[FEATURE_ORDER].fillna(0.0)
    y = df[args.label_col].map(normalize_label)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    model = RandomForestClassifier(
        n_estimators=300,
        max_depth=None,
        min_samples_split=4,
        n_jobs=-1,
        random_state=42,
        class_weight="balanced",
    )
    model.fit(X_train, y_train)

    pred = model.predict(X_test)
    print(classification_report(y_test, pred))

    bundle = {"model": model, "feature_order": FEATURE_ORDER}
    os.makedirs(os.path.dirname(args.output), exist_ok=True)
    joblib.dump(bundle, args.output)
    print(f"Saved model to: {args.output}")


if __name__ == "__main__":
    main()

