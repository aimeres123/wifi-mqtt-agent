import unittest
from pathlib import Path

import pandas as pd

from wifi_mqtt_agent.pcapng_reader import read_tcp_packets
from wifi_mqtt_agent.real_evaluation import wilson
from wifi_mqtt_agent.watch import evaluate_window, mqtt_types

RAW = Path(__file__).resolve().parents[1] / "data" / "raw"


class WatchTests(unittest.TestCase):
    def test_mqtt_types_two_messages(self):
        self.assertEqual(mqtt_types(b"\x30\x02ab" + b"\x40\x02\x00\x01"), [3, 4])

    def test_wilson_bounds(self):
        lo, hi = wilson(0, 10)
        self.assertEqual(lo, 0.0)
        self.assertGreater(hi, 20)
        self.assertEqual(wilson(0, 0), [None, None])

    @unittest.skipUnless((RAW / "sessions").exists(), "requiere capturas")
    def test_live_features_match_labels_on_real_captures(self):
        feats = Path(__file__).resolve().parents[1] / "data/processed/experiments/real_session_features.csv"
        df = pd.read_csv(feats, encoding="utf-8-sig")
        for r in df.itertuples():
            p = next(RAW.rglob(r.capture_id + ".pcapng"))
            pred = int(bool(evaluate_window(read_tcp_packets(p), r.capture_id)))
            self.assertEqual(pred, r.behavior_label, r.capture_id)


if __name__ == "__main__":
    unittest.main()
