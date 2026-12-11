"""Entrenamiento, umbral de validación y detección híbrida."""

from __future__ import annotations

import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import f1_score, precision_score, recall_score
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from .simulation import FEATURE_COLUMNS
from .rules import evaluate_rules


def _choose_threshold(y_true: np.ndarray, scores: np.ndarray) -> tuple[float, dict]:
    """Select an anomaly-score threshold using validation data only."""
    candidates = np.unique(np.quantile(scores, np.linspace(0.05, 0.98, 150)))
    best = None
    for threshold in candidates:
        pred = (scores >= threshold).astype(int)
        f1 = f1_score(y_true, pred, zero_division=0)
        precision = precision_score(y_true, pred, zero_division=0)
        recall = recall_score(y_true, pred, zero_division=0)
        fp = int(((pred == 1) & (y_true == 0)).sum())
        tn = int(((pred == 0) & (y_true == 0)).sum())
        fpr = fp / (fp + tn) if (fp + tn) else 0.0
        candidate = (f1, -fpr, threshold, precision, recall, fpr)
        if best is None or candidate[:2] > best[:2]:
            best = candidate
    if best is None:
        raise RuntimeError("No fue posible seleccionar un umbral con validación")
    return float(best[2]), {
        "validation_f1": float(best[0]),
        "validation_precision": float(best[3]),
        "validation_recall": float(best[4]),
        "validation_fpr": float(best[5]),
    }


def train_model(dataset_path: str | Path, model_path: str | Path) -> dict:
    df = pd.read_csv(dataset_path)
    train = df[df["split"] == "train"].copy()
    valid = df[df["split"] == "validation"].copy()
    if train.empty or valid.empty:
        raise ValueError("El dataset debe contener particiones train y validation")

    # Isolation Forest aprende únicamente de observaciones legítimas de train.
    train_benign = train[train["label_suspicious"] == 0]
    if len(train_benign) < 30:
        raise ValueError("Se requieren al menos 30 eventos legítimos para entrenar")

    pipeline = Pipeline(
        steps=[
            ("scaler", StandardScaler()),
            (
                "isolation_forest",
                IsolationForest(
                    n_estimators=200,
                    contamination="auto",
                    random_state=42,
                    n_jobs=-1,
                ),
            ),
        ]
    )
    pipeline.fit(train_benign[FEATURE_COLUMNS])

    valid_scores = -pipeline.decision_function(valid[FEATURE_COLUMNS])
    model_threshold, model_stats = _choose_threshold(
        valid["label_suspicious"].to_numpy(dtype=int), valid_scores
    )

    valid_rules = evaluate_rules(valid)
    hybrid_scores = valid_scores
    hybrid_pred_for_threshold = None
    # Threshold selection optimises the combined detector on validation.
    candidates = np.unique(np.quantile(hybrid_scores, np.linspace(0.05, 0.98, 150)))
    y_valid = valid["label_suspicious"].to_numpy(dtype=int)
    best_hybrid = None
    rule_signal = valid_rules["rule_alert"].to_numpy(dtype=int)
    for threshold in candidates:
        prediction = np.maximum(rule_signal, (hybrid_scores >= threshold).astype(int))
        f1 = f1_score(y_valid, prediction, zero_division=0)
        fp = int(((prediction == 1) & (y_valid == 0)).sum())
        tn = int(((prediction == 0) & (y_valid == 0)).sum())
        fpr = fp / (fp + tn) if (fp + tn) else 0.0
        candidate = (f1, -fpr, threshold)
        if best_hybrid is None or candidate[:2] > best_hybrid[:2]:
            best_hybrid = candidate
            hybrid_pred_for_threshold = prediction
    if best_hybrid is None:
        raise RuntimeError("No fue posible seleccionar el umbral híbrido")

    artifact = {
        "pipeline": pipeline,
        "features": FEATURE_COLUMNS,
        "model_threshold": model_threshold,
        "hybrid_threshold": float(best_hybrid[2]),
        "metadata": {
            "algorithm": "StandardScaler + IsolationForest",
            "training_rows": int(len(train)),
            "training_benign_rows": int(len(train_benign)),
            "validation_rows": int(len(valid)),
            "seed": 42,
            "threshold_selection": "F1 en validación; desempate por menor FPR",
            "model_validation": model_stats,
            "hybrid_validation_f1": float(best_hybrid[0]),
        },
    }
    path = Path(model_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(artifact, path)

    metadata_path = path.with_suffix(".json")
    metadata_path.write_text(json.dumps(artifact["metadata"], indent=2, ensure_ascii=False), encoding="utf-8")
    return artifact["metadata"]


def score_events(df: pd.DataFrame, artifact: dict) -> pd.DataFrame:
    missing = set(artifact["features"]) - set(df.columns)
    if missing:
        raise ValueError(f"Faltan características requeridas: {sorted(missing)}")

    result = df.copy()
    scores = -artifact["pipeline"].decision_function(result[artifact["features"]])
    rules = evaluate_rules(result)
    result["anomaly_score"] = scores
    result["rule_alert"] = rules["rule_alert"]
    result["rule_severity"] = rules["rule_severity"]
    result["rule_reasons"] = rules["rule_reasons"]
    result["iforest_alert"] = (scores >= artifact["model_threshold"]).astype(int)
    result["hybrid_alert"] = np.maximum(
        result["rule_alert"].to_numpy(dtype=int),
        (scores >= artifact["hybrid_threshold"]).astype(int),
    )

    reasons = []
    severities = []
    for row in result.itertuples(index=False):
        parts = []
        if row.rule_reasons:
            parts.append(row.rule_reasons)
        if row.iforest_alert:
            parts.append("Desviación estadística respecto al perfil legítimo aprendido")
        reasons.append("; ".join(parts) if parts else "Sin señales que superen los umbrales")
        if row.hybrid_alert == 0:
            severities.append("SIN_ALERTA")
        elif row.rule_severity == "ALTA":
            severities.append("ALTA")
        else:
            severities.append("MEDIA")
    result["hybrid_reasons"] = reasons
    result["hybrid_severity"] = severities
    return result


def load_artifact(model_path: str | Path) -> dict:
    path = Path(model_path)
    if not path.exists():
        raise FileNotFoundError(f"No existe el modelo: {path}. Ejecute primero el comando train.")
    return joblib.load(path)
