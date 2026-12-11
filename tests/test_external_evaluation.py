import numpy as np, pandas as pd
from wifi_mqtt_agent.external_evaluation import ATTACKS, client_group, confusion_metrics, run


def _fake(dirpath, kind="biflow", seed=0):
    rng = np.random.RandomState(seed)
    def mk(n, attack, ips, pkts):
        return pd.DataFrame({"ip_src": rng.choice(ips, n), "ip_dst": "192.168.1.7",
            "prt_src": rng.randint(30000, 60000, n), "prt_dst": 1883, "proto": 6,
            "fwd_num_pkts": rng.poisson(pkts, n) + 1, "fwd_num_bytes": rng.poisson(pkts * 60, n) + 60,
            "fwd_num_rst_flags": 0, "is_attack": attack})
    mk(1, 0, ["x"], 1)
    mk_n = mk(600, 0, [f"10.0.0.{i}" for i in range(8)], 7); mk_n.to_csv(dirpath / f"{kind}_normal.csv", index=False)
    for a in ATTACKS:
        pd.concat([mk(100, 0, ["10.0.0.9"], 7), mk(100, 1, ["192.168.2.5"], 300)]).to_csv(dirpath / f"{kind}_{a}.csv", index=False)


def test_metrics_and_group():
    m = confusion_metrics(np.array([1, 1, 0, 0]), np.array([1, 0, 0, 1]))
    assert (m["tp"], m["tn"], m["fp"], m["fn"]) == (1, 1, 1, 1) and m["fpr"] == 0.5
    df = pd.DataFrame({"ip_src": ["a", "b"], "ip_dst": ["b", "a"], "prt_src": [50000, 1883], "prt_dst": [1883, 50000]})
    assert set(client_group(df)) == {"a"}  # ambas direcciones -> mismo cliente


def test_run_no_leak_and_detects(tmp_path):
    _fake(tmp_path)
    r = run(tmp_path, tmp_path / "out", "biflow", calib_clients=2)
    assert not set(r["train_clients"]) & set(r["calibration_clients"])
    assert "fwd_num_rst_flags" in r["features_dropped_constant"]
    assert not {"ip_src", "prt_dst"} & set(r["features_used"])
    assert r["pooled"]["recall"] > 0.9 and (tmp_path / "out" / "external_biflow_metrics.json").exists()


def test_improved_variant(tmp_path):
    _fake(tmp_path)
    r = run(tmp_path, tmp_path / "out", "biflow", 0.99, calib_clients=2, variant="improved")
    assert not set(r["train_clients"]) & set(r["calibration_clients"])
    assert r["pooled"]["hybrid_if_plus_novelty"]["recall"] > 0.9
    assert (tmp_path / "out" / "external_biflow_improved_q0.99_metrics.json").exists()
