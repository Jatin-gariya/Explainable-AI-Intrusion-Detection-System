import pandas as pd

from src.generate_data import generate_flows
from src.features import add_flow_features
from src.model import HybridIntrusionDetector


def test_synthetic_data_has_balanced_classes():
    frame = generate_flows(n_normal=100, n_attack=100)
    assert set(frame["label"].unique()) == {0, 1}


def test_feature_engineering_is_finite():
    frame = generate_flows(n_normal=20, n_attack=20)
    enriched = add_flow_features(frame)
    assert len(enriched) == 40
    assert enriched.select_dtypes(include="number").apply(lambda s: s.isin([float("inf")]).sum()).sum() == 0


def test_detector_training_and_prediction():
    frame = generate_flows(n_normal=300, n_attack=100)
    detector = HybridIntrusionDetector().fit(frame)
    probabilities = detector.predict_proba(frame.head(20))
    assert probabilities.shape == (20,)
    assert probabilities.min() >= 0
    assert probabilities.max() <= 1
