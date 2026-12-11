"""Módulo E: evaluación EXTERNA de Isolation Forest con MQTT-IoT-IDS2020 (flujos).

Independiente de events_synthetic.csv, real_session_features.csv y holdout-manual-v1.csv:
no se escribe en sus directorios y no se asume equivalencia entre sus características.

Unidad de observación: un flujo (biflow = ambas direcciones en una fila; uniflow = una dirección).
Protocolo (sin fuga):
  * Entrenamiento: SOLO flujos benignos de `*_normal.csv`, de un subconjunto de dispositivos cliente.
  * Calibración del umbral: flujos benignos de `*_normal.csv` de OTROS dispositivos cliente
    (partición por grupo; cuantil fijado a priori, sin ver ataques).
  * Prueba: los 4 archivos de ataque (scan_A, scan_sU, sparta, mqtt_bruteforce). Son capturas distintas
    a `normal`; sus flujos is_attack=0 se usan como benignos de prueba (cambio de captura).
  * Excluidas: IPs y puertos (identificadores/atajos: el ataque siempre viene de 192.168.2.5 y sparta
    siempre usa el puerto 22). `proto` se reduce a is_udp. Se descartan columnas constantes en
    entrenamiento (IF no puede dividir por ellas). Se aplica log1p a columnas con cola pesada.
"""
from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler

from .real_evaluation import wilson  # reutilizado sin modificar

ATTACKS = ["scan_A", "scan_sU", "sparta", "mqtt_bruteforce"]
ID_COLS = ["ip_src", "ip_dst", "prt_src", "prt_dst", "proto"]
SEED = 42


def confusion_metrics(y: np.ndarray, pred: np.ndarray) -> dict:
    tp = int(((y == 1) & (pred == 1)).sum()); tn = int(((y == 0) & (pred == 0)).sum())
    fp = int(((y == 0) & (pred == 1)).sum()); fn = int(((y == 1) & (pred == 0)).sum())
    d = lambda a, b: round(a / b, 4) if b else None
    p, r = d(tp, tp + fp), d(tp, tp + fn)
    return {"tp": tp, "tn": tn, "fp": fp, "fn": fn, "n": int(len(y)),
            "precision": p, "recall": r,
            "f1": round(2 * p * r / (p + r), 4) if p and r else 0.0,
            "accuracy": d(tp + tn, len(y)), "fpr": d(fp, fp + tn),
            "recall_ci95": wilson(tp, tp + fn), "fpr_ci95": wilson(fp, fp + tn)}


def client_group(df: pd.DataFrame) -> pd.Series:
    """Dispositivo cliente = extremo con el puerto efímero (mayor). Agrupa ambas direcciones."""
    return df.ip_src.where(df.prt_src > df.prt_dst, df.ip_dst)


def _load(folder: Path, kind: str) -> dict[str, pd.DataFrame]:
    out = {}
    for name in ["normal", *ATTACKS]:
        df = pd.read_csv(folder / f"{kind}_{name}.csv")
        df["client"] = client_group(df)
        df["scenario"] = name
        out[name] = df
    return out


def _features(df: pd.DataFrame) -> pd.DataFrame:
    x = df.drop(columns=[c for c in ID_COLS + ["is_attack", "client", "scenario"] if c in df.columns])
    x["is_udp"] = (df.proto == 17).astype(int)
    return x


def build_pipeline() -> Pipeline:
    log = FunctionTransformer(lambda a: np.log1p(np.clip(a, 0, None)), feature_names_out="one-to-one")
    return Pipeline([("log1p", log), ("scaler", StandardScaler()),
                     ("iforest", IsolationForest(n_estimators=200, random_state=SEED, n_jobs=-1))])


def _derived(df: pd.DataFrame, x: pd.DataFrame) -> pd.DataFrame:
    """Características derivadas del propio flujo (sin identificadores). Solo biflow las admite todas."""
    x = x.copy()
    if "fwd_num_pkts" in df and "bwd_num_pkts" in df:
        tp = df.fwd_num_pkts + df.bwd_num_pkts; tb = df.fwd_num_bytes + df.bwd_num_bytes
        x["total_pkts"], x["total_bytes"] = tp, tb
        x["bytes_per_pkt"] = tb / tp
        x["pkt_asym"] = (df.fwd_num_pkts - df.bwd_num_pkts).abs() / tp   # 0 = simétrico
        x["psh_ratio"] = (df.fwd_num_psh_flags + df.bwd_num_psh_flags) / tp
        x["duration_est"] = df.fwd_mean_iat * df.fwd_num_pkts
    return x


class PerProtocolIF:
    """Un Isolation Forest por protocolo de transporte (TCP/UDP) + regla de novedad.

    Motivo: el tráfico benigno es bimodal (MQTT/TCP y DNS/UDP). Con un solo modelo, un flujo TCP de
    1 paquete queda "dentro" de la masa de DNS. Todo se entrena SOLO con benignos.
    Regla de novedad: columnas constantes en el benigno de entrenamiento (RST/URG = 0) que toman otro
    valor en un flujo -> alerta (señal nunca vista en benigno; IF no puede usarla).
    """
    def __init__(self, const_cols: list[str]):
        self.const_cols = const_cols; self.models: dict[int, tuple] = {}

    def fit(self, df: pd.DataFrame, X: pd.DataFrame):
        for proto in sorted(df.proto.unique()):
            m = (df.proto == proto).to_numpy()
            if m.sum() < 50:
                continue
            Xp = X[m]; keep = [c for c in Xp.columns if Xp[c].nunique() > 1]
            self.models[proto] = (build_pipeline().fit(Xp[keep]), keep)
        return self

    def score(self, df: pd.DataFrame, X: pd.DataFrame) -> np.ndarray:
        out = np.full(len(df), np.inf)       # protocolo no visto en entrenamiento = máxima anomalía
        for proto, (mdl, keep) in self.models.items():
            m = (df.proto == proto).to_numpy()
            if m.any():
                out[m] = -mdl.decision_function(X[m][keep])
        return out

    def novelty(self, df: pd.DataFrame) -> np.ndarray:
        cols = [c for c in self.const_cols if c in df.columns]
        return (df[cols] != 0).any(axis=1).astype(int).to_numpy() if cols else np.zeros(len(df), int)


def run(data_dir: Path, out_dir: Path, kind: str = "biflow", quantile: float = 0.95,
        calib_clients: int = 4, variant: str = "baseline") -> dict:
    if variant == "improved":
        return run_improved(data_dir, out_dir, kind, quantile, calib_clients)
    data = _load(Path(data_dir), kind)
    normal = data["normal"]
    if normal.is_attack.any():
        raise ValueError("El archivo normal contiene is_attack=1")
    # --- partición por dispositivo cliente (sin fuga entre entrenamiento y calibración)
    rng = np.random.RandomState(SEED)
    clients = sorted(normal.client.unique()); rng.shuffle(clients)
    calib_set, train_set = set(clients[:calib_clients]), set(clients[calib_clients:])
    train, calib = normal[normal.client.isin(train_set)], normal[normal.client.isin(calib_set)]
    assert not (set(train.client) & set(calib.client))
    X_train = _features(train)
    keep = [c for c in X_train.columns if X_train[c].nunique() > 1]
    dropped = sorted(set(X_train.columns) - set(keep))
    X_train = X_train[keep]
    model = build_pipeline().fit(X_train)
    score = lambda df: -model.decision_function(_features(df)[keep])   # mayor = más anómalo
    thr = float(np.quantile(score(calib), quantile))

    # --- prueba: cada escenario con sus propios benignos (otra captura)
    test = pd.concat([data[a] for a in ATTACKS], ignore_index=True)
    test["score"] = score(test)
    test["pred"] = (test.score > thr).astype(int)
    train_vecs = set(map(tuple, X_train.round(9).to_numpy()))
    test["dup_in_train"] = [tuple(r) in train_vecs for r in _features(test)[keep].round(9).to_numpy()]

    res = {"dataset": f"MQTT-IoT-IDS2020 {kind} (externo; independiente de sintético/local/holdout)",
           "unit_of_observation": "flujo " + ("bidireccional" if kind == "biflow" else "unidireccional"),
           "features_used": keep, "features_dropped_constant": dropped,
           "excluded_identifiers": ID_COLS, "preprocessing": "log1p -> StandardScaler -> IsolationForest(200, seed 42)",
           "train_clients": sorted(train_set), "calibration_clients": sorted(calib_set),
           "train_flows": len(train), "calibration_flows": len(calib),
           "threshold_rule": f"cuantil {quantile} de puntuaciones benignas de calibración (a priori)",
           "threshold": thr,
           "calibration_fpr_check": round(float((score(calib) > thr).mean()), 4)}
    y, p = test.is_attack.to_numpy(), test.pred.to_numpy()
    res["pooled"] = {**confusion_metrics(y, p), "roc_auc": round(float(roc_auc_score(y, test.score)), 4),
                     "avg_precision": round(float(average_precision_score(y, test.score)), 4)}
    res["per_scenario"] = {}
    for a in ATTACKS:
        t = test[test.scenario == a]
        ya = t.is_attack.to_numpy()
        res["per_scenario"][a] = {**confusion_metrics(ya, t.pred.to_numpy()),
                                  "attack_flows": int(ya.sum()), "benign_flows": int((1 - ya).sum()),
                                  "roc_auc": round(float(roc_auc_score(ya, t.score)), 4)}
    res["leakage_checks"] = {
        "train_calibration_client_overlap": 0,
        "test_benign_vectors_identical_to_train_pct": round(100 * float(test[test.is_attack == 0].dup_in_train.mean()), 1),
        "test_attack_vectors_identical_to_train_pct": round(100 * float(test[test.is_attack == 1].dup_in_train.mean()), 1)}
    res["limitations"] = [
        "Dataset simulado de red IoT (MQTT sobre Ethernet/TCP-UDP); no contiene Wi-Fi, TLS ni las CVE de Mbed TLS.",
        "Ataques: escaneos (TCP ACK, UDP), fuerza bruta SSH (sparta) y fuerza bruta MQTT; NO equivalen a A1/A2 locales.",
        "Sin marca temporal en las características: no se puede particionar por tiempo.",
        "Un único atacante (192.168.2.5); los flujos benignos de prueba provienen de las mismas capturas de ataque.",
        "Las características de flujo no se alinean con real_session_features.csv; no se comparan cifras entre experimentos."]
    out_dir = Path(out_dir); out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / f"external_{kind}_metrics.json").write_text(json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")
    test.drop(columns=["client"]).to_csv(out_dir / f"external_{kind}_scored_test.csv", index=False)
    return res


def run_improved(data_dir: Path, out_dir: Path, kind: str = "biflow", quantile: float = 0.95,
                 calib_clients: int = 4) -> dict:
    """Variante mejorada: características derivadas + IF por protocolo + regla de novedad.
    Misma partición, mismos datos y mismo protocolo que `baseline`; el umbral por protocolo se fija con
    los benignos de calibración (cuantil a priori). Los resultados se guardan con otro nombre de archivo."""
    data = _load(Path(data_dir), kind)
    normal = data["normal"]
    rng = np.random.RandomState(SEED)
    clients = sorted(normal.client.unique()); rng.shuffle(clients)
    calib_set, train_set = set(clients[:calib_clients]), set(clients[calib_clients:])
    train, calib = normal[normal.client.isin(train_set)], normal[normal.client.isin(calib_set)]
    feat = lambda d: _derived(d, _features(d))
    Xtr = feat(train)
    const = [c for c in Xtr.columns if Xtr[c].nunique() <= 1]
    raw_const = [c for c in ["fwd_num_rst_flags", "bwd_num_rst_flags", "fwd_num_urg_flags", "bwd_num_urg_flags",
                             "num_rst_flags", "num_urg_flags"] if c in train and train[c].nunique() <= 1]
    det = PerProtocolIF(raw_const).fit(train, Xtr)
    # umbral por protocolo: cuantil de las puntuaciones benignas de calibración de ese protocolo
    cs = det.score(calib, feat(calib)); thr = {}
    for proto in det.models:
        thr[proto] = float(np.quantile(cs[(calib.proto == proto).to_numpy()], quantile))
    def predict(d):
        sc = det.score(d, feat(d)); t = d.proto.map(thr).fillna(-np.inf).to_numpy()
        return sc, (sc > t).astype(int), det.novelty(d)
    test = pd.concat([data[a] for a in ATTACKS], ignore_index=True)
    test["score"], test["if_pred"], test["novelty_pred"] = predict(test)
    test["pred"] = ((test.if_pred == 1) | (test.novelty_pred == 1)).astype(int)
    _, cif, cnov = predict(calib)
    res = {"dataset": f"MQTT-IoT-IDS2020 {kind} (externo) - variante mejorada",
           "variant": "improved: derived features + IsolationForest per transport protocol + benign-constant novelty rule",
           "features_derived": [c for c in feat(train.head(5)).columns if c not in _features(train.head(5)).columns],
           "benign_constant_columns_used_by_novelty_rule": raw_const,
           "train_clients": sorted(train_set), "calibration_clients": sorted(calib_set),
           "threshold_rule": f"cuantil {quantile} por protocolo sobre benignos de calibración (a priori)",
           "thresholds_by_proto": {str(k): v for k, v in thr.items()},
           "calibration_fpr_check": round(float(((cif | cnov) == 1).mean()), 4)}
    y = test.is_attack.to_numpy()
    def block(pred, d=None, yy=None):
        yy = y if yy is None else yy
        return confusion_metrics(yy, pred)
    res["pooled"] = {"hybrid_if_plus_novelty": {**block(test.pred.to_numpy()),
                         "roc_auc_if_score": round(float(roc_auc_score(y, np.nan_to_num(test.score, posinf=1e9))), 4)},
                     "if_only": block(test.if_pred.to_numpy()), "novelty_only": block(test.novelty_pred.to_numpy())}
    res["per_scenario"] = {}
    for a in ATTACKS:
        t = test[test.scenario == a]; ya = t.is_attack.to_numpy()
        res["per_scenario"][a] = {"hybrid_if_plus_novelty": {**confusion_metrics(ya, t.pred.to_numpy()),
                                  "attack_flows": int(ya.sum()), "benign_flows": int((1 - ya).sum())},
                                  "if_only": confusion_metrics(ya, t.if_pred.to_numpy())}
    res["limitations"] = ["Misma advertencia que la variante baseline: dataset simulado sin Wi-Fi/TLS/CVE.",
        "La variante se diseñó tras inspeccionar los cuatro ataques (diagnóstico de por qué IF fallaba en escaneos); "
        "no hay un conjunto de ataques reservado que no se haya visto durante el diseño. Los umbrales NO se ajustaron con ataques.",
        "Los FP de mqtt_bruteforce provienen de DNS benigno de dispositivos no vistos (192.168.2.x): desplazamiento de dominio."]
    out_dir = Path(out_dir); out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / f"external_{kind}_improved_q{quantile}_metrics.json").write_text(json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")
    return res
