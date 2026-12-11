from dataclasses import dataclass
from pathlib import Path
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import (accuracy_score, classification_report, confusion_matrix,
                             precision_score, recall_score, f1_score, roc_auc_score)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import RobustScaler

from .features import add_flow_features


@dataclass
class DetectionArtifacts:
    scaler: RobustScaler
    classifier: RandomForestClassifier
    anomaly_detector: IsolationForest
    feature_names: list[str]


def prepare_xy(frame: pd.DataFrame):
    enriched = add_flow_features(frame)
    feature_names = [c for c in enriched.columns if c != "label"]
    return enriched[feature_names], enriched["label"].astype(int), feature_names


class HybridIntrusionDetector:
    def __init__(self, classifier_weight: float = 0.75):
        self.classifier_weight = classifier_weight
        self.artifacts: DetectionArtifacts | None = None

    def fit(self, frame: pd.DataFrame):
        x, y, names = prepare_xy(frame)
        train_x, _, train_y, _ = train_test_split(
            x, y, test_size=0.25, random_state=42, stratify=y
        )
        scaler = RobustScaler()
        scaled = scaler.fit_transform(train_x)

        classifier = RandomForestClassifier(
            n_estimators=200, max_depth=16, min_samples_leaf=2,
            class_weight="balanced", random_state=42, n_jobs=-1
        )
        classifier.fit(scaled, train_y)

        anomaly_detector = IsolationForest(
            n_estimators=200, contamination=min(max(float(y.mean()), 0.05), 0.5),
            random_state=42, n_jobs=-1
        )
        anomaly_detector.fit(scaled)

        self.artifacts = DetectionArtifacts(scaler, classifier, anomaly_detector, names)
        return self

    def predict_proba(self, frame: pd.DataFrame) -> np.ndarray:
        if self.artifacts is None:
            raise RuntimeError("Detector is not fitted")
        enriched = add_flow_features(frame)
        x = enriched[self.artifacts.feature_names]
        scaled = self.artifacts.scaler.transform(x)

        supervised = self.artifacts.classifier.predict_proba(scaled)[:, 1]
        raw_anomaly = -self.artifacts.anomaly_detector.score_samples(scaled)
        anomaly = (raw_anomaly - raw_anomaly.min()) / (np.ptp(raw_anomaly) + 1e-12)
        return np.clip(
            self.classifier_weight * supervised + (1 - self.classifier_weight) * anomaly,
            0, 1
        )

    def predict(self, frame: pd.DataFrame, threshold: float = 0.5) -> np.ndarray:
        return (self.predict_proba(frame) >= threshold).astype(int)

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(self, path)

    @staticmethod
    def load(path: Path) -> "HybridIntrusionDetector":
        return joblib.load(path)


def evaluate(detector: HybridIntrusionDetector, frame: pd.DataFrame) -> dict:
    _, y, _ = prepare_xy(frame)
    probability = detector.predict_proba(frame)
    prediction = (probability >= 0.5).astype(int)
    return {
        "accuracy": accuracy_score(y, prediction),
        "precision": precision_score(y, prediction, zero_division=0),
        "recall": recall_score(y, prediction, zero_division=0),
        "f1": f1_score(y, prediction, zero_division=0),
        "roc_auc": roc_auc_score(y, probability),
        "confusion_matrix": confusion_matrix(y, prediction).tolist(),
        "classification_report": classification_report(y, prediction, output_dict=True),
    }
