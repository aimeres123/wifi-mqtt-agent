"""Reglas de política configurables para el laboratorio.

Los umbrales aquí son parámetros experimentales iniciales, no estándares
universales ni criterios oficiales para diagnosticar CVE.
"""

from __future__ import annotations

import pandas as pd


def evaluate_rules(df: pd.DataFrame) -> pd.DataFrame:
    results = []
    for row in df.itertuples(index=False):
        reasons: list[str] = []
        high = False
        medium = False

        if int(row.mqtt_tls) == 0:
            reasons.append("Conexión MQTT sin TLS según el puerto/perfil observado")
            high = True
        if int(row.auth_failures_5m) >= 4:
            reasons.append("Múltiples fallos de autenticación en una ventana de 5 minutos")
            high = True
        if int(row.reconnects_5m) >= 8:
            reasons.append("Frecuencia elevada de reconexiones MQTT")
            medium = True
        if int(row.wifi_reconnects_5m) >= 6:
            reasons.append("Frecuencia elevada de reconexiones Wi-Fi reportadas por el simulador")
            medium = True

        severity = "ALTA" if high else ("MEDIA" if medium else "SIN_ALERTA")
        results.append(
            {
                "rule_alert": int(bool(reasons)),
                "rule_severity": severity,
                "rule_reasons": "; ".join(reasons),
            }
        )
    return pd.DataFrame(results, index=df.index)
