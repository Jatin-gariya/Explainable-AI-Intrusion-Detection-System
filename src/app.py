from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Deque

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
import pandas as pd

from .model import HybridIntrusionDetector


ROOT = Path(__file__).resolve().parents[1]
MODEL_PATH = ROOT / "models" / "hybrid_detector.joblib"


class Flow(BaseModel):
    duration: float = Field(ge=0)
    packet_count: float = Field(ge=0)
    byte_count: float = Field(ge=0)
    syn_count: float = Field(ge=0)
    ack_count: float = Field(ge=0)
    fin_count: float = Field(ge=0)
    rst_count: float = Field(ge=0)
    unique_ports: float = Field(ge=0)
    flow_rate: float = Field(ge=0)
    byte_rate: float = Field(ge=0)


app = FastAPI(title="AI-Driven Real-Time Network Intrusion Detection System")
detector = HybridIntrusionDetector.load(MODEL_PATH) if MODEL_PATH.exists() else None
recent_alerts: Deque[dict] = deque(maxlen=100)


@app.get("/health")
def health():
    return {"status": "ok", "model_loaded": detector is not None}


@app.post("/predict")
def predict(flow: Flow, threshold: float = 0.5):
    if detector is None:
        return {"error": "Model not trained. Run python -m src.train first."}
    if not 0 <= threshold <= 1:
        return {"error": "threshold must be between 0 and 1"}

    frame = pd.DataFrame([flow.model_dump()])
    probability = float(detector.predict_proba(frame)[0])
    attack = probability >= threshold
    severity = "critical" if probability >= 0.85 else "high" if probability >= 0.65 else "medium" if attack else "low"
    result = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "attack": bool(attack),
        "confidence": round(probability, 4),
        "severity": severity,
    }
    if attack:
        recent_alerts.append(result)
    return result


@app.get("/alerts")
def alerts(limit: int = 20):
    return {"alerts": list(reversed(list(recent_alerts)))[:limit]}


@app.get("/metrics")
def metrics():
    report_path = ROOT / "reports" / "evaluation.json"
    evaluation = {}
    if report_path.exists():
        import json
        evaluation = json.loads(report_path.read_text(encoding="utf-8"))

    alerts_list = list(recent_alerts)
    return {
        "model_loaded": detector is not None,
        "active_alerts": len(alerts_list),
        "evaluation": {
            "accuracy": evaluation.get("accuracy"),
            "precision": evaluation.get("precision"),
            "recall": evaluation.get("recall"),
            "f1": evaluation.get("f1"),
            "roc_auc": evaluation.get("roc_auc"),
        },
    }


FRONTEND_DIR = ROOT / "frontend"
if FRONTEND_DIR.exists():
    app.mount("/", StaticFiles(directory=FRONTEND_DIR, html=True), name="frontend")
