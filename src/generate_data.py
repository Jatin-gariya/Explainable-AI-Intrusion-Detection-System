from pathlib import Path
import numpy as np
import pandas as pd


FEATURE_COLUMNS = [
    "duration", "packet_count", "byte_count", "syn_count", "ack_count",
    "fin_count", "rst_count", "unique_ports", "flow_rate", "byte_rate",
]


def generate_flows(n_normal: int = 4500, n_attack: int = 1500, seed: int = 42) -> pd.DataFrame:
    rng = np.random.default_rng(seed)

    normal = pd.DataFrame({
        "duration": rng.gamma(2.0, 1.2, n_normal),
        "packet_count": rng.poisson(25, n_normal),
        "byte_count": rng.lognormal(8.5, 0.8, n_normal),
        "syn_count": rng.poisson(3, n_normal),
        "ack_count": rng.poisson(15, n_normal),
        "fin_count": rng.poisson(2, n_normal),
        "rst_count": rng.poisson(0.2, n_normal),
        "unique_ports": rng.poisson(2, n_normal),
        "flow_rate": rng.normal(20, 5, n_normal),
        "byte_rate": rng.lognormal(7, 0.6, n_normal),
    })

    attack = pd.DataFrame({
        "duration": rng.gamma(0.5, 0.25, n_attack),
        "packet_count": rng.lognormal(5.0, 0.7, n_attack),
        "byte_count": rng.lognormal(10.5, 1.0, n_attack),
        "syn_count": rng.poisson(45, n_attack),
        "ack_count": rng.poisson(5, n_attack),
        "fin_count": rng.poisson(0.5, n_attack),
        "rst_count": rng.poisson(12, n_attack),
        "unique_ports": rng.poisson(18, n_attack),
        "flow_rate": rng.normal(180, 45, n_attack),
        "byte_rate": rng.lognormal(10, 1.2, n_attack),
    })

    normal["label"] = 0
    attack["label"] = 1
    frame = pd.concat([normal, attack], ignore_index=True).sample(frac=1, random_state=seed)
    frame[[*FEATURE_COLUMNS, "label"]] = frame[[*FEATURE_COLUMNS, "label"]].clip(lower=0)
    return frame


if __name__ == "__main__":
    output = Path(__file__).resolve().parents[1] / "data" / "synthetic_flows.csv"
    output.parent.mkdir(parents=True, exist_ok=True)
    generate_flows().to_csv(output, index=False)
    print(f"Saved {output}")
