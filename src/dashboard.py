from pathlib import Path
import pandas as pd
import streamlit as st
import time

from src.model import HybridIntrusionDetector


ROOT = Path(__file__).resolve().parents[1]
MODEL_PATH = ROOT / "models" / "hybrid_detector.joblib"
DATA_PATH = ROOT / "data" / "synthetic_flows.csv"

st.set_page_config(page_title="Network IDS Monitoring", layout="wide")
st.title("AI-Driven Real-Time Network Intrusion Detection")

if not MODEL_PATH.exists():
    st.warning("Model not found. Run `python -m src.train` before using predictions.")
    st.stop()

@st.cache_resource
def load_detector():
    return HybridIntrusionDetector.load(MODEL_PATH)


detector = load_detector()
mode = st.sidebar.radio("Mode", ["Manual prediction", "CSV traffic replay"])
threshold = st.sidebar.slider("Attack threshold", 0.1, 0.9, 0.5, 0.05)

if mode == "Manual prediction":
    st.subheader("Manual Network Flow Prediction")
    col1, col2, col3 = st.columns(3)
    with col1:
        duration = st.number_input("Duration", 0.0, 1000.0, 1.0)
        packet_count = st.number_input("Packet count", 0.0, 100000.0, 20.0)
        byte_count = st.number_input("Byte count", 0.0, 1e9, 50000.0)
        syn_count = st.number_input("SYN count", 0.0, 100000.0, 3.0)
    with col2:
        ack_count = st.number_input("ACK count", 0.0, 100000.0, 15.0)
        fin_count = st.number_input("FIN count", 0.0, 100000.0, 2.0)
        rst_count = st.number_input("RST count", 0.0, 100000.0, 1.0)
        unique_ports = st.number_input("Unique ports", 0.0, 65535.0, 3.0)
    with col3:
        flow_rate = st.number_input("Flow rate", 0.0, 100000.0, 20.0)
        byte_rate = st.number_input("Byte rate", 0.0, 1e9, 8000.0)

    if st.button("Analyze flow", type="primary"):
        flow = pd.DataFrame([{
            "duration": duration,
            "packet_count": packet_count,
            "byte_count": byte_count,
            "syn_count": syn_count,
            "ack_count": ack_count,
            "fin_count": fin_count,
            "rst_count": rst_count,
            "unique_ports": unique_ports,
            "flow_rate": flow_rate,
            "byte_rate": byte_rate,
        }])
        probability = float(detector.predict_proba(flow)[0])
        attack = probability >= threshold
        st.metric("Attack probability", f"{probability:.3f}")
        if attack:
            st.error("Intrusion detected — investigate the flow")
        else:
            st.success("Flow appears benign")
        st.progress(probability)

else:
    st.subheader("CSV Traffic Replay")
    uploaded = st.file_uploader("Upload flow CSV", type=["csv"])
    source = uploaded if uploaded is not None else (DATA_PATH if DATA_PATH.exists() else None)
    if source is None:
        st.info("Generate data with `python -m src.generate_data`")
    else:
        frame = pd.read_csv(source)
        st.caption(f"Loaded {len(frame)} flow records")
        limit = st.slider("Replay record limit", 10, min(500, len(frame)), min(100, len(frame)))
        replay = frame.drop(columns=["label"], errors="ignore").head(limit)
        if st.button("Start replay", type="primary"):
            probabilities = detector.predict_proba(replay)
            predictions = probabilities >= threshold
            result = replay.copy()
            result["probability"] = probabilities
            result["prediction"] = ["Attack" if value else "Benign" for value in predictions]
            st.dataframe(result, use_container_width=True)

            attack_count = int(predictions.sum())
            c1, c2, c3 = st.columns(3)
            c1.metric("Records replayed", len(replay))
            c2.metric("Potential attacks", attack_count)
            c3.metric("Average probability", f"{probabilities.mean():.3f}")

            st.bar_chart(result.set_index(result.index)["probability"])

st.caption("Prototype dashboard — benchmark and live-capture validation are required before production use.")
