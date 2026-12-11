from pathlib import Path
import argparse
import json
import pandas as pd

from .generate_data import generate_flows
from .model import HybridIntrusionDetector, evaluate
from .cicids_adapter import load_cicids_directory


ROOT = Path(__file__).resolve().parents[1]
DATA_PATH = ROOT / "data" / "synthetic_flows.csv"
MODEL_PATH = ROOT / "models" / "hybrid_detector.joblib"
REPORT_PATH = ROOT / "reports" / "evaluation.json"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--cic", action="store_true", help="Train on CIC-IDS2017 data instead of synthetic data."
    )
    args = parser.parse_args()

    if args.cic:
        frame = load_cicids_directory(ROOT / "data" / "MachineLearningCVE")
        benign = frame[frame["label"] == 0]
        attacks = frame[frame["label"] == 1]
        per_class = 150_000
        benign = benign.sample(n=min(per_class, len(benign)), random_state=42)
        attacks = attacks.sample(n=min(per_class, len(attacks)), random_state=42)
        frame = pd.concat([benign, attacks], ignore_index=True).sample(frac=1, random_state=42)
    else:
        if not DATA_PATH.exists():
            generate_flows().to_csv(DATA_PATH, index=False)
        frame = pd.read_csv(DATA_PATH)

    train_count = int(len(frame) * 0.8)
    train_frame = frame.iloc[:train_count]
    test_frame = frame.iloc[train_count:].reset_index(drop=True)

    detector = HybridIntrusionDetector().fit(train_frame)
    detector.save(MODEL_PATH)
    metrics = evaluate(detector, test_frame)

    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    REPORT_PATH.write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    print(json.dumps(metrics, indent=2))


if __name__ == "__main__":
    main()
