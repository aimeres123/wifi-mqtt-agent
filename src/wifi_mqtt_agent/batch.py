"""Lotes de sesiones reales con plan, etiquetas y partición declarados de antemano.

El plan (batch_plan.csv) fija ANTES de capturar: perfil, parámetros, clase (benigna o
anomalía A1 de alta frecuencia) y partición desarrollo/prueba. Las etiquetas de
anomalía provienen de este plan (escenario generado por el autor), no de los datos.
"""
from __future__ import annotations

import getpass
import random
import time
from pathlib import Path

import pandas as pd

from .experiment import record_benign_session
from .pcapng_reader import read_tcp_packets
from .watch import features_from_packets

PROFILE = {1883: "OPEN", 1884: "AUTH", 8883: "TLS"}


def make_plan(ports: list[int], benign_per_port: int, a1_per_port: int, seed: int = 42) -> pd.DataFrame:
    rng = random.Random(seed)
    rows = []
    for port in ports:
        kinds = [("BENIGN", benign_per_port)] + ([("A1_HIGH_FREQUENCY", a1_per_port)] if port != 8883 else [])
        for kind, n in kinds:
            for i in range(n):
                if kind == "BENIGN":
                    count, interval = rng.randint(10, 30), round(rng.uniform(0.3, 2.0), 2)
                else:
                    count, interval = rng.randint(30, 60), round(rng.uniform(0.04, 0.12), 3)
                rows.append({"plan_id": f"{PROFILE[port]}-{kind}-{i + 1:02d}", "port": port, "kind": kind,
                             "count": count, "interval": interval,
                             "behavior_label": 0 if kind == "BENIGN" else 1,
                             "split": "test" if i % 3 == 2 else "dev",  # fijado antes de capturar
                             "capture_id": "", "status": "pending"})
    rng.shuffle(rows)
    return pd.DataFrame(rows)


def run_batch(interface: str, username: str | None, ca_file: str | None, plan_path: Path, root: Path,
              ports: list[int], benign_per_port: int, a1_per_port: int, seed: int = 42) -> dict:
    plan = pd.read_csv(plan_path, dtype=str, keep_default_na=False) if plan_path.exists() \
        else make_plan(ports, benign_per_port, a1_per_port, seed).astype(str)
    plan.to_csv(plan_path, index=False, encoding="utf-8")
    password = None
    if any(int(p) in (1884, 8883) for p in plan.port):
        password = getpass.getpass(f"Contraseña MQTT para {username} (una sola vez): ")
    done = failed = 0
    for idx, row in plan.iterrows():
        if row.status == "done":
            continue
        port = int(row.port)
        try:
            s = record_benign_session(interface=interface, port=port, count=int(row["count"]),
                                      interval=float(row.interval),
                                      username=username if port in (1884, 8883) else None,
                                      ca_file=ca_file if port == 8883 else None,
                                      root=root, password=password)
            plan.loc[idx, ["capture_id", "status"]] = [s["capture_id"], "done"]
            done += 1
        except Exception as exc:  # una sesión fallida no detiene el lote
            plan.loc[idx, "status"] = f"failed: {type(exc).__name__}"
            failed += 1
            print(f"[AVISO] {row.plan_id}: {exc}")
        plan.to_csv(plan_path, index=False, encoding="utf-8")
        time.sleep(2)
    return {"done": done, "failed": failed, "pending": int((plan.status == "pending").sum()),
            "plan": str(plan_path)}


def build_real_dataset(root: Path, plan_path: Path, out_dir: Path) -> dict:
    """Une el dataset original con las sesiones del lote y escribe dev/test v2."""
    exp = root / "data" / "processed" / "experiments"
    dev = pd.read_csv(exp / "real_session_features.csv", encoding="utf-8-sig")
    test = pd.read_csv(exp / "holdout" / "holdout-complete.csv", encoding="utf-8-sig")
    plan = pd.read_csv(plan_path, dtype=str, keep_default_na=False)
    new_rows, skipped = {"dev": [], "test": []}, []
    for r in plan[plan.status == "done"].itertuples():
        if int(r.port) == 8883:  # PUBLISH no visible bajo TLS: no entra al dataset de comportamiento
            skipped.append(r.plan_id)
            continue
        pcap = root / "data" / "raw" / "sessions" / f"{r.capture_id}.pcapng"
        sj = pd.read_json(exp / f"{r.capture_id}.session.json", typ="series")
        f = features_from_packets(read_tcp_packets(pcap), float(sj["capture_duration_seconds"]))
        if f is None:
            skipped.append(r.plan_id)
            continue
        f.pop("port")
        new_rows[r.split].append({"capture_id": r.capture_id, "scenario_id": r.plan_id, "scenario": r.kind,
                                  "security_profile": PROFILE[int(r.port)], "behavior_label": int(r.behavior_label),
                                  "label_scope": "session", "source_label_scope": "batch_plan",
                                  "capture_duration_s": f.pop("capture_duration_s"), **f})
    out_dir.mkdir(parents=True, exist_ok=True)
    dev2 = pd.concat([dev, pd.DataFrame(new_rows["dev"])], ignore_index=True)
    test2 = pd.concat([test, pd.DataFrame(new_rows["test"])], ignore_index=True)
    dev2.to_csv(out_dir / "dev_v2.csv", index=False, encoding="utf-8-sig")
    test2.to_csv(out_dir / "test_v2.csv", index=False, encoding="utf-8-sig")
    return {"dev_sessions": len(dev2), "dev_benign": int((dev2.behavior_label == 0).sum()),
            "test_sessions": len(test2), "test_anomalies": int((test2.behavior_label == 1).sum()),
            "skipped_tls_or_empty": skipped, "dev_csv": str(out_dir / "dev_v2.csv"),
            "test_csv": str(out_dir / "test_v2.csv")}
