"""Generación reproducible de eventos sintéticos para la primera evaluación.

Estos eventos NO son capturas reales ni reproducciones de CVE. Son datos
controlados para comprobar la tubería de características y los detectores.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import numpy as np
import pandas as pd

FEATURE_COLUMNS = [
    "mqtt_tls",
    "auth_failures_5m",
    "reconnects_5m",
    "publish_rate_min",
    "avg_payload_bytes",
    "unique_topics_5m",
    "retained_ratio",
    "client_id_changed",
    "wifi_reconnects_5m",
]

# 720 observaciones y particiones independientes a nivel de sesión.
PARTITION_PLAN = {
    "train": {
        "normal": 280,
        "legitimate_irregular": 40,
    },
    "validation": {
        "normal": 90,
        "legitimate_irregular": 30,
        "insecure_mqtt": 20,
        "auth_anomaly": 10,
        "behavior_anomaly": 10,
    },
    "test": {
        "normal": 135,
        "legitimate_irregular": 45,
        "insecure_mqtt": 30,
        "auth_anomaly": 15,
        "behavior_anomaly": 15,
    },
}


def _sample_event(
    rng: np.random.Generator,
    scenario: str,
    split: str,
    index: int,
) -> dict:
    """Create one feature window for a benign or suspicious scenario."""
    # Base profile: ordinary secure MQTT telemetry.
    event = {
        "mqtt_tls": 1,
        "auth_failures_5m": int(rng.poisson(0.15)),
        "reconnects_5m": int(rng.poisson(0.45)),
        "publish_rate_min": float(np.clip(rng.normal(5.0, 1.8), 0.2, 12.0)),
        "avg_payload_bytes": float(np.clip(rng.normal(120, 35), 20, 260)),
        "unique_topics_5m": int(np.clip(rng.poisson(2.0) + 1, 1, 5)),
        "retained_ratio": float(rng.beta(1.2, 8.0)),
        "client_id_changed": int(rng.random() < 0.01),
        "wifi_reconnects_5m": int(rng.poisson(0.25)),
    }

    if scenario == "legitimate_irregular":
        # Benign variation: firmware update, telemetry batch or temporary
        # connectivity instability. This tests false-positive behaviour.
        event.update(
            auth_failures_5m=int(rng.choice([0, 1, 2, 3, 4, 5], p=[0.45, 0.25, 0.14, 0.09, 0.05, 0.02])),
            publish_rate_min=float(np.clip(rng.normal(15, 7), 4, 36)),
            avg_payload_bytes=float(np.clip(rng.normal(390, 230), 80, 1100)),
            unique_topics_5m=int(rng.integers(2, 8)),
            retained_ratio=float(rng.beta(1.8, 5.5)),
            client_id_changed=int(rng.random() < 0.04),
            reconnects_5m=int(rng.integers(1, 5)),
            wifi_reconnects_5m=int(rng.integers(0, 5)),
        )
    elif scenario == "insecure_mqtt":
        # A policy finding: MQTT over a non-TLS listener.
        event.update(mqtt_tls=0)
    elif scenario == "auth_anomaly":
        # A controlled pattern of repeated authentication failures.
        event.update(
            auth_failures_5m=int(rng.choice([2, 3, 4, 5, 6, 7, 8, 9], p=[0.08, 0.12, 0.15, 0.16, 0.16, 0.13, 0.11, 0.09])),
            reconnects_5m=int(rng.integers(1, 8)),
        )
    elif scenario == "behavior_anomaly":
        # A synthetic deviation in message frequency, payloads and topics.
        event.update(
            publish_rate_min=float(rng.uniform(18, 58)),
            avg_payload_bytes=float(rng.uniform(300, 1700)),
            unique_topics_5m=int(rng.integers(4, 13)),
            retained_ratio=float(rng.uniform(0.18, 0.82)),
            client_id_changed=int(rng.random() < 0.38),
            reconnects_5m=int(rng.integers(2, 9)),
            wifi_reconnects_5m=int(rng.integers(0, 7)),
        )
    elif scenario != "normal":
        raise ValueError(f"Escenario desconocido: {scenario}")

    is_suspicious = int(scenario in {"insecure_mqtt", "auth_anomaly", "behavior_anomaly"})
    # Fixed base date makes the synthetic dataset reproducible.
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    stamp = base + timedelta(seconds=index * 17 + int(rng.integers(0, 12)))
    device_num = int(rng.integers(1, 9))

    return {
        "event_id": f"{split[:1].upper()}-{index:04d}",
        "timestamp_utc": stamp.isoformat(),
        "session_id": f"{split}-session-{index // 20:03d}",
        "device_id": f"iot-sim-{device_num:02d}",
        "scenario": scenario,
        "split": split,
        "label_suspicious": is_suspicious,
        **event,
    }


def generate_dataset(output_path: str | Path, seed: int = 42) -> pd.DataFrame:
    """Generate the defined 720-row synthetic dataset and persist it as CSV."""
    rng = np.random.default_rng(seed)
    rows: list[dict] = []
    index = 1

    for split, scenarios in PARTITION_PLAN.items():
        for scenario, count in scenarios.items():
            for _ in range(count):
                rows.append(_sample_event(rng, scenario, split, index))
                index += 1

    df = pd.DataFrame(rows)
    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(output, index=False, encoding="utf-8")
    return df
