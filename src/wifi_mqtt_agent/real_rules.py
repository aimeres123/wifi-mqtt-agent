"""Reglas experimentales para capturas MQTT reales.

Los umbrales son provisionales y específicos del laboratorio.
No representan estándares universales ni detección de CVE.
"""

from __future__ import annotations

import pandas as pd

DEFAULT_THRESHOLDS = {
    "publish_rate": 300.0,
    "publish_interval_ms": 150.0,
    "connection_count": 4,
    "connections_per_minute": 5.0,
    "flow_duration_seconds": 1.0,
}

REQUIRED_COLUMNS = [
    "max_publish_rate_per_minute_5s",
    "mean_intra_stream_publish_interval_ms",
    "connection_count",
    "connections_per_minute",
    "mean_flow_observed_duration_s",
]


def evaluate_real_rules(
    events: pd.DataFrame,
    thresholds: dict | None = None,
) -> pd.DataFrame:
    """Aplica reglas experimentales sin modificar el DataFrame recibido."""

    if events.empty:
        raise ValueError("El conjunto de observaciones está vacío.")

    missing = set(REQUIRED_COLUMNS) - set(events.columns)
    if missing:
        raise ValueError(f"Faltan características: {sorted(missing)}")

    config = DEFAULT_THRESHOLDS.copy()

    if thresholds is not None:
        unknown = set(thresholds) - set(config)
        if unknown:
            raise ValueError(f"Umbrales desconocidos: {sorted(unknown)}")
        config.update(thresholds)

    # Copiar antes de cualquier conversión.
    result = events.copy(deep=True)

    for column in REQUIRED_COLUMNS:
        result[column] = pd.to_numeric(
            result[column], errors="coerce"
        )
        if result[column].isna().any():
            raise ValueError(
                f"La característica {column} contiene valores inválidos."
            )

    result["rule_high_frequency"] = (
        (result["max_publish_rate_per_minute_5s"] > config["publish_rate"])
        & (
            result["mean_intra_stream_publish_interval_ms"]
            < config["publish_interval_ms"]
        )
    )

    result["rule_short_connections"] = (
        (result["connection_count"] >= config["connection_count"])
        & (
            result["connections_per_minute"]
            >= config["connections_per_minute"]
        )
        & (
            result["mean_flow_observed_duration_s"]
            < config["flow_duration_seconds"]
        )
    )

    result["rule_alert"] = (
        result["rule_high_frequency"]
        | result["rule_short_connections"]
    ).astype(int)

    reasons = []

    for row in result.itertuples(index=False):
        parts = []

        if row.rule_high_frequency:
            parts.append("HIGH_PUBLISH_FREQUENCY")

        if row.rule_short_connections:
            parts.append("FREQUENT_SHORT_CONNECTIONS")

        reasons.append("; ".join(parts) if parts else "NO_RULE_TRIGGERED")

    result["rule_reasons"] = reasons
    result["rule_version"] = "real-lab-v1"

    return result
