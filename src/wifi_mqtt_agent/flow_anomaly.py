"""Detector de anomalías a nivel de CONEXIÓN TCP para capturas locales (Módulo E2).

Unidad de observación: una conexión TCP (flujo) dentro de un PCAPNG. Características solo de TIEMPO
(duración, intervalo medio entre paquetes, paquetes/s): se calculan igual con MQTT en claro o con TLS
(no leen contenido), y solo requieren marcas de tiempo, por lo que el agente las obtiene directamente
del PCAPNG sin TShark. No usa IPs, puertos ni etiquetas. Entrenamiento: SOLO conexiones benignas.

Etiquetas: sessions.csv marca como benignas todas las sesiones grabadas con `record-session`, incluidas
4 sesiones del lote que `batch_plan.csv` declara A1 de antemano. Aquí la etiqueta es la del plan
(fijado antes de capturar) cuando existe; sessions.csv y los demás archivos NO se modifican.

Independiente de real_session_features.csv y de los experimentos anteriores; no reemplaza sus cifras.
"""
from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import roc_auc_score
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler

from .pcapng_reader import read_tcp_packets
from .real_evaluation import wilson

FEATURES = ["duration_s", "mean_iat_s", "pkts_per_s"]
SEED = 42
QUANTILE = 0.99


def stream_features(pcapng: Path) -> pd.DataFrame:
    """Una fila por conexión TCP (clave = par de extremos IP:puerto)."""
    groups: dict[tuple, list[float]] = defaultdict(list)
    for p in read_tcp_packets(pcapng):
        groups[tuple(sorted([(p.src, p.sport), (p.dst, p.dport)]))].append(p.ts)
    rows = []
    for i, (key, ts) in enumerate(sorted(groups.items(), key=lambda kv: min(kv[1]))):
        t = np.sort(np.array(ts)); dur = float(t[-1] - t[0])
        rows.append({"stream": i, "n_pkts": len(t), "duration_s": dur,
                     "mean_iat_s": float(np.diff(t).mean()) if len(t) > 1 else 0.0,
                     "pkts_per_s": len(t) / max(dur, 1e-3)})
    return pd.DataFrame(rows)


def _log1p(a):
    return np.log1p(np.clip(a, 0, None))


def build_pipeline() -> Pipeline:
    log = FunctionTransformer(_log1p, feature_names_out="one-to-one")
    return Pipeline([("log1p", log), ("scaler", StandardScaler()),
                     ("iforest", IsolationForest(n_estimators=300, random_state=SEED))])


def fit(benign: pd.DataFrame, quantile: float = QUANTILE, features: list[str] = FEATURES) -> dict:
    pipe = build_pipeline().fit(benign[features])
    thr = float(np.quantile(-pipe.decision_function(benign[features]), quantile))
    return {"pipeline": pipe, "threshold": thr, "features": features, "quantile": quantile,
            "training_flows": int(len(benign))}


def score(model: dict, flows: pd.DataFrame) -> pd.DataFrame:
    out = flows.copy()
    out["anomaly_score"] = -model["pipeline"].decision_function(out[model["features"]])
    out["flow_alert"] = (out.anomaly_score > model["threshold"]).astype(int)
    return out


def save(model: dict, path: Path, extra: dict | None = None) -> None:
    path = Path(path); path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, path)
    meta = {k: v for k, v in model.items() if k != "pipeline"} | (extra or {})
    path.with_suffix(".json").write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")


def load(path: Path) -> dict:
    return joblib.load(path)


# ---------------------------------------------------------------- conjunto de datos local
def build_local_flows(root: Path) -> pd.DataFrame:
    root = Path(root); exp = root / "data" / "processed" / "experiments"
    sessions = pd.read_csv(exp / "sessions.csv", encoding="utf-8-sig").set_index("capture_id")
    plan = pd.read_csv(exp / "batch_plan.csv", encoding="utf-8-sig", dtype=str, keep_default_na=False)
    plan = plan[plan.status == "done"].set_index("capture_id")
    rows = []
    for f in sorted((root / "data" / "raw" / "sessions").glob("*.pcapng")):
        cid = f.stem
        if cid.startswith("A1"): label, scen, prof = 1, "A1", "OPEN"
        elif cid.startswith("A2"): label, scen, prof = 1, "A2", "OPEN"
        elif cid in sessions.index:
            label, prof = int(sessions.loc[cid, "behavior_label"]), sessions.loc[cid, "security_profile"]
            scen = "BENIGN"
            if cid in plan.index and int(plan.loc[cid, "behavior_label"]) == 1:   # etiqueta del plan
                label, scen = 1, "A1"
        else:
            continue
        t = stream_features(f)
        if t.empty:
            continue
        rows.append(t.assign(capture_id=cid, label=label, scenario=scen, profile=prof))
    return pd.concat(rows, ignore_index=True)


def _holdout_ids(root: Path) -> list[str]:
    h = pd.read_csv(Path(root) / "data/processed/experiments/holdout/holdout-manual-v1.csv", encoding="utf-8-sig")
    return h.capture_id.tolist()


def evaluate_local(root: Path, out_dir: Path, quantile: float = QUANTILE) -> dict:
    """(1) Leave-One-Session-Out sobre todas las sesiones; (2) holdout manual v1 (mismas 5 sesiones)."""
    D = build_local_flows(root); ben, an = D[D.label == 0], D[D.label == 1]
    # (1) LOSO: cada sesión benigna se puntúa con un modelo entrenado sin ella.
    loso = []
    for cid in ben.capture_id.unique():
        m = fit(ben[ben.capture_id != cid], quantile)
        loso.append(score(m, ben[ben.capture_id == cid]))
    loso = pd.concat(loso); m_all = fit(ben, quantile); an_s = score(m_all, an)
    sess = lambda d: d.groupby(["capture_id", "scenario"]).flow_alert.max().reset_index()
    sb, sa = sess(loso), sess(an_s)
    res = {"protocol": "E2: detector por conexión TCP (solo benigno en entrenamiento; LOSO para benignos)",
           "features": FEATURES, "quantile": quantile,
           "labels_note": "etiquetas de batch_plan.csv cuando existen (4 sesiones AUTH que sessions.csv marca benignas son A1)",
           "benign_sessions": int(sb.shape[0]), "a1_sessions": int((sa.scenario == "A1").sum()),
           "a2_sessions": int((sa.scenario == "A2").sum()), "a2_streams": int((an_s.scenario == "A2").sum())}
    fp = int(sb.flow_alert.sum()); n = len(sb)
    res["loso_session_level"] = {"benign_false_positives": fp, "benign_sessions": n,
        "fpr": round(fp / n, 4), "fpr_ci95": wilson(fp, n),
        "A1_detected": int(sa[sa.scenario == "A1"].flow_alert.sum()), "A1_total": int((sa.scenario == "A1").sum()),
        "A2_detected": int(sa[sa.scenario == "A2"].flow_alert.sum()), "A2_total": int((sa.scenario == "A2").sum())}
    for s in ("A1", "A2"):
        sub = an_s[an_s.scenario == s]
        y = np.r_[np.zeros(len(loso)), np.ones(len(sub))]
        res["loso_session_level"][f"auc_{s}_stream_level"] = round(float(roc_auc_score(y, np.r_[loso.anomaly_score, sub.anomaly_score])), 4)
    tp = res["loso_session_level"]["A1_detected"] + res["loso_session_level"]["A2_detected"]
    tot = res["loso_session_level"]["A1_total"] + res["loso_session_level"]["A2_total"]
    pr = tp / (tp + fp) if tp + fp else None; rc = tp / tot
    res["loso_session_level"]["pooled"] = {"tp": tp, "fn": tot - tp, "fp": fp, "tn": n - fp,
        "precision": round(pr, 4) if pr else None, "recall": round(rc, 4),
        "recall_ci95": wilson(tp, tot),
        "f1": round(2 * pr * rc / (pr + rc), 4) if pr and rc else 0.0, "accuracy": round((tp + n - fp) / (tot + n), 4)}
    # (2) holdout manual v1: entrenar sin esas sesiones, evaluar solo en ellas.
    hold = _holdout_ids(root); tr = ben[~ben.capture_id.isin(hold)]; te = D[D.capture_id.isin(hold)]
    mh = fit(tr, quantile); th = sess(score(mh, te)).merge(te[["capture_id", "label"]].drop_duplicates(), on="capture_id")
    y, p = th.label.to_numpy(), th.flow_alert.to_numpy()
    c = lambda a, b: int(((y == a) & (p == b)).sum())
    res["holdout_manual_v1_session_level"] = {"tp": c(1, 1), "tn": c(0, 0), "fp": c(0, 1), "fn": c(1, 0),
        "train_benign_sessions": int(tr.capture_id.nunique()), "n": int(len(th)),
        "warning": "n=5; ilustrativo. Se entrena con más sesiones benignas que el holdout original (10)."}
    res["limitations"] = [
        "Capturas en loopback (127.0.0.1) de un solo PC: no son tramas Wi-Fi ni tráfico de dispositivos IoT reales.",
        "A1 y A2 son escenarios generados por el autor; no hay ataques reales ni CVE.",
        "Las 3 características (tiempo) se eligieron conociendo la naturaleza de A1/A2 (tasa y duración); un conjunto de "
        "10 características incluyendo tamaños dio AUC A1=0.78 y 0/9 A1 detectados (dilución). Se compararon 4 conjuntos; no se afinó más.",
        "El resultado depende del umbral (cuantil 0.99 fijado a priori): con otras características el margen era estrecho.",
        "Un detector basado en tiempos equivale en la práctica a aprender el rango normal de tasa/duración; no detecta ataques lentos.",
        "35 sesiones benignas y 13 anómalas: los intervalos de Wilson son amplios."]
    out_dir = Path(out_dir); out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "flow_anomaly_local_metrics.json").write_text(json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")
    pd.concat([loso.assign(split="loso_benign"), an_s.assign(split="anomalous")]).to_csv(out_dir / "flow_anomaly_local_scored.csv", index=False)
    save(m_all, Path(root) / "models" / "flow_anomaly_local.joblib",
         {"trained_on": "todas las conexiones benignas locales (35 sesiones)", "label_source": "sessions.csv + batch_plan.csv"})
    return res


# ---------------------------------------------------------------- integración con el agente
def flow_alerts(pcapng: Path, model: dict) -> pd.DataFrame:
    t = stream_features(pcapng)
    return score(model, t) if not t.empty else t
