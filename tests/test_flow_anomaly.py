import numpy as np, pandas as pd
from wifi_mqtt_agent import flow_anomaly as fa
from wifi_mqtt_agent.pcapng_reader import TcpPacket


def test_stream_features_groups_by_connection(monkeypatch):
    pk = [TcpPacket(i, 100 + i * 0.5, "127.0.0.1", 50000, "127.0.0.1", 1883, 0, b"") for i in range(5)]
    pk += [TcpPacket(9, 100.2, "127.0.0.1", 1883, "127.0.0.1", 50000, 0, b""),
           TcpPacket(10, 100.1, "127.0.0.1", 50001, "127.0.0.1", 1883, 0, b""),
           TcpPacket(11, 100.15, "127.0.0.1", 50001, "127.0.0.1", 1883, 0, b"")]
    monkeypatch.setattr(fa, "read_tcp_packets", lambda p: pk)
    t = fa.stream_features("x.pcapng")
    assert len(t) == 2 and set(t.columns) >= set(fa.FEATURES)
    assert t.n_pkts.max() == 6          # ambos sentidos en la misma conexión


def test_fit_score_flags_fast_streams_only():
    rng = np.random.RandomState(0)
    dur = rng.uniform(10, 30, 40); n = rng.randint(60, 120, 40)
    benign = pd.DataFrame({"duration_s": dur, "mean_iat_s": dur / n, "pkts_per_s": n / dur})
    fast = pd.DataFrame({"duration_s": [2.0, 0.3], "mean_iat_s": [0.012, 0.02], "pkts_per_s": [80.0, 60.0]})
    m = fa.fit(benign, 0.99)
    assert score_alerts(m, fast) == 2 and score_alerts(m, benign.head(10)) == 0


def score_alerts(m, df):
    return int(fa.score(m, df).flow_alert.sum())


def test_model_is_picklable(tmp_path):
    rng = np.random.RandomState(1)
    b = pd.DataFrame({"duration_s": rng.uniform(5, 20, 30), "mean_iat_s": rng.uniform(.1, .3, 30), "pkts_per_s": rng.uniform(3, 8, 30)})
    p = tmp_path / "m.joblib"; fa.save(fa.fit(b), p); assert fa.load(p)["threshold"] > 0
