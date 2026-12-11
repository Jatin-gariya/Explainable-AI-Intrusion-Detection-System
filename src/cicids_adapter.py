from pathlib import Path
import numpy as np
import pandas as pd


PROJECT_COLUMNS = [
    "duration", "packet_count", "byte_count", "syn_count", "ack_count",
    "fin_count", "rst_count", "unique_ports", "flow_rate", "byte_rate",
]


def clean_columns(frame: pd.DataFrame) -> pd.DataFrame:
    frame = frame.copy()
    frame.columns = [str(column).strip() for column in frame.columns]
    return frame


def get_column(frame: pd.DataFrame, name: str, default: float = 0.0) -> pd.Series:
    if name in frame.columns:
        series = pd.to_numeric(frame[name], errors="coerce")
        return series.fillna(default)
    return pd.Series(default, index=frame.index, dtype="float64")


def adapt_cicids_frame(frame: pd.DataFrame) -> pd.DataFrame:
    frame = clean_columns(frame)

    duration = get_column(frame, "Flow Duration") / 1_000_000.0
    packet_count = (
        get_column(frame, "Total Fwd Packets")
        + get_column(frame, "Total Backward Packets")
    )
    byte_count = (
        get_column(frame, "Total Length of Fwd Packets")
        + get_column(frame, "Total Length of Bwd Packets")
    )

    destination_port = get_column(frame, "Destination Port")
    result = pd.DataFrame({
        "duration": duration,
        "packet_count": packet_count,
        "byte_count": byte_count,
        "syn_count": get_column(frame, "SYN Flag Count"),
        "ack_count": get_column(frame, "ACK Flag Count"),
        "fin_count": get_column(frame, "FIN Flag Count"),
        "rst_count": get_column(frame, "RST Flag Count"),
        "unique_ports": (destination_port > 0).astype(float),
        "flow_rate": get_column(frame, "Flow Packets/s"),
        "byte_rate": get_column(frame, "Flow Bytes/s"),
    })

    if "Label" in frame.columns:
        result["label"] = frame["Label"].astype(str).str.strip().str.lower().apply(
            lambda label: 0 if label == "benign" else 1
        )

    return result.replace([np.inf, -np.inf], 0).clip(lower=0).fillna(0)


def load_cicids_directory(directory: Path) -> pd.DataFrame:
    frames = []
    for csv_path in sorted(directory.glob("*.csv")):
        if csv_path.name.lower() == "synthetic_flows.csv":
            continue
        frame = pd.read_csv(csv_path)
        adapted = adapt_cicids_frame(frame)
        if "label" in adapted:
            frames.append(adapted)
    if not frames:
        raise ValueError("No CIC-IDS2017 CSV files with a Label column were found")
    return pd.concat(frames, ignore_index=True)
