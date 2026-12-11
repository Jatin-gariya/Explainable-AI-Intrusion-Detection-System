# AI-Driven Real-Time Network Intrusion Detection System

A college major project for detecting anomalous and malicious network flows using a hybrid of supervised Random Forest and unsupervised Isolation Forest models, a FastAPI backend, and an HTML/CSS/JavaScript monitoring dashboard.

## Status: approximately 50% complete

### Completed
- Synthetic normal/malicious flow dataset generator
- Data validation and network-flow feature engineering
- Hybrid Random Forest + Isolation Forest detector
- Train/evaluate/save pipeline
- FastAPI prediction and alert endpoints
- HTML/CSS/JavaScript dashboard with manual and replay modes
- Unit tests for core pipeline

### Remaining for the final project
- Real packet capture through Scapy/Zeek/Suricata
- Add CIC-IDS2017 or UNSW-NB15 benchmarking
- Multi-class attack family classification
- Live database, authentication, and role-based access
- Docker deployment and CI/CD
- Explainable AI with SHAP
- Concept drift and model retraining monitoring
- Field, latency, and adversarial robustness evaluation

## Project structure

```text
src/              core application and API code
frontend/         HTML, CSS, and JavaScript dashboard
data/             generated prototype dataset
models/           trained model artifacts
reports/          evaluation outputs
tests/            automated tests
```

## Setup

```powershell
C:/Python313/python.exe -m pip install -r requirements.txt
C:/Python313/python.exe -m src.generate_data
C:/Python313/python.exe -m src.train
C:/Python313/python.exe -m uvicorn src.app:app --reload
```

Open the HTML dashboard at `http://localhost:8000` and API documentation at `http://localhost:8000/docs`.

## Core workflow

1. Capture or upload network-flow records.
2. Validate required fields and engineer derived features.
3. Scale features with RobustScaler.
4. Calculate a Random Forest probability and Isolation Forest anomaly score.
5. Combine both scores using a configurable weight.
6. Apply a configurable threshold and severity rule.
7. Store, display, and explain alerts.
8. Evaluate with accuracy, precision, recall, F1, ROC-AUC, and confusion matrix.
