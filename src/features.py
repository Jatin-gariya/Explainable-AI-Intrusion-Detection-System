from typing import Iterable

import numpy as np
import pandas as pd


def add_flow_features(frame: pd.DataFrame) -> pd.DataFrame:
    result = frame.copy()
    result["packet_to_byte_ratio"] = result["packet_count"] / (result["byte_count"] + 1)
    result["syn_ratio"] = result["syn_count"] / (result["packet_count"] + 1)
    result["rst_ratio"] = result["rst_count"] / (result["packet_count"] + 1)
    result["port_density"] = result["unique_ports"] / (result["duration"] + 1)
    return result.replace([np.inf, -np.inf], 0).fillna(0)


def validate_columns(frame: pd.DataFrame, required: Iterable[str]) -> None:
    missing = set(required) - set(frame.columns)
    if missing:
        raise ValueError(f"Missing required features: {sorted(missing)}")
