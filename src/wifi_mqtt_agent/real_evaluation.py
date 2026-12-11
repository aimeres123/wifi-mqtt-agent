"""Evaluación sobre capturas reales con protocolo explícito.

Desarrollo: real_session_features.csv (umbrales de reglas ya congelados).
Prueba: holdout-complete.csv, sin capturas en común con desarrollo.
Isolation Forest se entrena SOLO con las sesiones benignas de desarrollo y su umbral
se fija a priori (percentil 95 de las puntuaciones de entrenamiento), sin mirar la prueba.
Se reportan intervalos de Wilson al 95 % porque n es muy pequeño.
"""
from __future__ import annotations

import json
import math
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

from .real_rules import REQUIRED_COLUMNS, evaluate_real_rules


def wilson(k: int, n: int, z: float = 1.96) -> list[float | None]:
    if n == 0:
        return [None, None]
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(100 * (c - h), 1), round(100 * (c + h), 1)]


def _metrics(y: np.ndarray, pred: np.ndarray) -> dict:
    tp = int(((y == 1) & (pred == 1)).sum()); tn = int(((y == 0) & (pred == 0)).sum())
    fp = int(((y == 0) & (pred == 1)).sum()); fn = int(((y == 1) & (pred == 0)).sum())
    return {"tp": tp, "tn": tn, "fp": fp, "fn": fn,
            "recall_pct": round(100 * tp / (tp + fn), 1) if tp + fn else None,
            "recall_ci95": wilson(tp, tp + fn),
            "fpr_pct": round(100 * fp / (fp + tn), 1) if fp + tn else None,
            "fpr_ci95": wilson(fp, fp + tn),
            "precision_pct": round(100 * tp / (tp + fp), 1) if tp + fp else None,
            "accuracy_pct": round(100 * (tp + tn) / len(y), 1)}


def run(dev_csv: Path, test_csv: Path, out_dir: Path) -> dict:
    dev = pd.read_csv(dev_csv, encoding="utf-8-sig")
    test = pd.read_csv(test_csv, encoding="utf-8-sig")
    overlap = set(dev.capture_id) & set(test.capture_id)
    if overlap:
        raise ValueError(f"Desarrollo y prueba comparten capturas: {sorted(overlap)}")
    cols = REQUIRED_COLUMNS
    benign = dev[dev.behavior_label == 0]
    model = IsolationForest(n_estimators=200, random_state=42).fit(benign[cols])
    thr = float(np.percentile(-model.score_samples(benign[cols]), 95))  # fijado a priori
    y = test.behavior_label.astype(int).to_numpy()
    rules = evaluate_real_rules(test).rule_alert.to_numpy()
    iforest = (-model.score_samples(test[cols]) > thr).astype(int)
    hybrid = ((rules == 1) | (iforest == 1)).astype(int)
    result = {"protocol": __doc__.strip().splitlines()[0], "dev_benign_sessions": len(benign),
              "test_observations": len(test), "isolation_forest_threshold": thr,
              "detectors": {"Reglas": _metrics(y, rules), "Isolation Forest": _metrics(y, iforest),
                            "Híbrido": _metrics(y, hybrid)},
              "warning": "n=5: las cifras son ilustrativas; los intervalos de Wilson son muy amplios."}
    # Validación cruzada dejando una sesión benigna fuera: estima el FPR de Isolation Forest.
    fp = 0
    for i in benign.index:
        tr = benign.drop(i)
        m = IsolationForest(n_estimators=200, random_state=42).fit(tr[cols])
        t = float(np.percentile(-m.score_samples(tr[cols]), 95))
        fp += int((-m.score_samples(benign.loc[[i], cols]) > t)[0])
    result["loo_benign_isolation_forest"] = {"sessions": len(benign), "false_positives": fp,
                                             "fpr_pct": round(100 * fp / len(benign), 1),
                                             "fpr_ci95": wilson(fp, len(benign))}
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "real_holdout_metrics.json").write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    return result
