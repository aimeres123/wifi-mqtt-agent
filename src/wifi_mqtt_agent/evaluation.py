"""Evaluación independiente y generación de evidencias."""

from __future__ import annotations

import json
import platform
import sys
import time
from pathlib import Path

import psutil
import sklearn

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.metrics import confusion_matrix, accuracy_score, precision_score, recall_score, f1_score

from .detection import load_artifact, score_events


def _metric_row(name: str, y_true: np.ndarray, y_pred: np.ndarray) -> dict:
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    return {
        "detector": name,
        "precision_pct": precision_score(y_true, y_pred, zero_division=0) * 100,
        "recall_pct": recall_score(y_true, y_pred, zero_division=0) * 100,
        "f1_pct": f1_score(y_true, y_pred, zero_division=0) * 100,
        "accuracy_pct": accuracy_score(y_true, y_pred) * 100,
        "fpr_pct": (fp / (fp + tn) * 100) if (fp + tn) else 0.0,
        "tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp),
    }


def evaluate(dataset_path: str | Path, model_path: str | Path, output_dir: str | Path) -> pd.DataFrame:
    dataset = pd.read_csv(dataset_path)
    test = dataset[dataset["split"] == "test"].copy()
    if test.empty:
        raise ValueError("No hay eventos de prueba en el dataset")

    artifact = load_artifact(model_path)
    process = psutil.Process()
    rss_before = process.memory_info().rss
    cpu_before = time.process_time()
    wall_before = time.perf_counter()
    scored = score_events(test, artifact)
    wall_elapsed = time.perf_counter() - wall_before
    cpu_elapsed = time.process_time() - cpu_before
    rss_after = process.memory_info().rss
    performance = {
        "test_events": int(len(test)),
        "wall_time_total_seconds": wall_elapsed,
        "wall_time_per_event_ms": (wall_elapsed / len(test) * 1000) if len(test) else 0.0,
        "process_cpu_time_seconds": cpu_elapsed,
        "rss_before_mb": rss_before / (1024 * 1024),
        "rss_after_mb": rss_after / (1024 * 1024),
        "rss_delta_mb": (rss_after - rss_before) / (1024 * 1024),
        "python_version": sys.version.split()[0],
        "platform": platform.platform(),
        "scikit_learn_version": sklearn.__version__,
        "scope": "Scoring de la partición de prueba en una ejecución local; no incluye captura ni conexión al broker.",
    }
    y = scored["label_suspicious"].to_numpy(dtype=int)
    metrics = pd.DataFrame([
        _metric_row("Solo reglas", y, scored["rule_alert"].to_numpy(dtype=int)),
        _metric_row("Solo Isolation Forest", y, scored["iforest_alert"].to_numpy(dtype=int)),
        _metric_row("Sistema híbrido", y, scored["hybrid_alert"].to_numpy(dtype=int)),
    ])

    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    metrics.to_csv(out / "metrics.csv", index=False, float_format="%.4f")
    scored.to_csv(out / "test_scored.csv", index=False, encoding="utf-8")
    scored[scored["hybrid_alert"] == 1].to_csv(out / "alerts.csv", index=False, encoding="utf-8")
    (out / "metrics.json").write_text(
        json.dumps(metrics.to_dict(orient="records"), indent=2, ensure_ascii=False), encoding="utf-8"
    )
    (out / "performance.json").write_text(
        json.dumps(performance, indent=2, ensure_ascii=False), encoding="utf-8"
    )

    fig, ax = plt.subplots(figsize=(9, 5))
    plot_metrics = metrics.set_index("detector")[["precision_pct", "recall_pct", "f1_pct", "fpr_pct"]]
    plot_metrics.plot(kind="bar", ax=ax)
    ax.set_title("Comparación de detectores — conjunto de prueba sintético")
    ax.set_ylabel("Porcentaje (%)")
    ax.set_ylim(0, 105)
    ax.set_xlabel("")
    ax.grid(axis="y", alpha=0.25)
    ax.legend(loc="best")
    fig.tight_layout()
    fig.savefig(out / "comparacion_detectores.png", dpi=160)
    plt.close(fig)

    # Confusion matrices by detector.
    for name, col in [
        ("reglas", "rule_alert"),
        ("isolation_forest", "iforest_alert"),
        ("hibrido", "hybrid_alert"),
    ]:
        cm = confusion_matrix(y, scored[col].to_numpy(dtype=int), labels=[0, 1])
        fig, ax = plt.subplots(figsize=(4.5, 4))
        image = ax.imshow(cm)
        ax.set_title(f"Matriz de confusión — {name}")
        ax.set_xticks([0, 1], labels=["Legítimo", "Sospechoso"])
        ax.set_yticks([0, 1], labels=["Legítimo", "Sospechoso"])
        ax.set_xlabel("Predicción")
        ax.set_ylabel("Etiqueta real")
        for (i, j), value in np.ndenumerate(cm):
            ax.text(j, i, str(value), ha="center", va="center")
        fig.colorbar(image, ax=ax, fraction=0.046, pad=0.04)
        fig.tight_layout()
        fig.savefig(out / f"matriz_{name}.png", dpi=160)
        plt.close(fig)

    return metrics
