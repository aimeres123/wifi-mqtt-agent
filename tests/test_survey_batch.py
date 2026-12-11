import tempfile
import unittest
from pathlib import Path

import pandas as pd

from wifi_mqtt_agent.batch import build_real_dataset, make_plan
from wifi_mqtt_agent.wifi_survey import mask, parse_networks, security_class, summarize, survey_findings

EN = """SSID 1 : Casa
    Network type            : Infrastructure
    Authentication          : WPA2-Personal
    Encryption              : CCMP
    BSSID 1                 : aa:bb:cc:dd:ee:01
         Signal             : 80%
SSID 2 : Cafe
    Authentication          : Open
    Encryption              : None
    BSSID 1                 : aa:bb:cc:dd:ee:02
         Signal             : 55%
SSID 3 : Casa
    Authentication          : WPA3-Personal
    Encryption              : CCMP
    BSSID 1                 : aa:bb:cc:dd:ee:03
         Signal             : 40%
"""
ES = "SSID 1 : Lab\n    Autenticación          : WPA2-Personal\n    Cifrado                : CCMP\n    BSSID 1                 : aa\n         Señal              : 90%\n"
ROOT = Path(__file__).resolve().parents[1]


class SurveyTests(unittest.TestCase):
    def test_parse_and_summary(self):
        nets = parse_networks(EN)
        self.assertEqual(len(nets), 3)
        self.assertEqual(summarize(nets)["by_security"], {"WPA2": 1, "OPEN": 1, "WPA3": 1})

    def test_spanish(self):
        n = parse_networks(ES)[0]
        self.assertEqual((security_class(n["auth"]), n["signal"]), ("WPA2", 90))

    def test_mismatch_finding_masks_ssid(self):
        f = survey_findings(parse_networks(EN))
        self.assertEqual(len(f), 1)
        self.assertNotIn("Casa", f[0].evidence)
        self.assertTrue(mask("Casa").startswith("Ca***"))


class BatchTests(unittest.TestCase):
    def test_plan_is_reproducible_and_split_declared(self):
        a, b = make_plan([1883, 1884, 8883], 6, 4, 42), make_plan([1883, 1884, 8883], 6, 4, 42)
        self.assertTrue(a.equals(b))
        self.assertEqual(set(a.split), {"dev", "test"})
        self.assertFalse(((a.port == 8883) & (a.kind != "BENIGN")).any())  # sin A1 bajo TLS
        self.assertTrue((a[a.kind == "A1_HIGH_FREQUENCY"].interval.astype(float) < 0.15).all())
        self.assertTrue((a[a.kind == "BENIGN"].interval.astype(float) >= 0.3).all())

    @unittest.skipUnless((ROOT / "data/raw/sessions").exists(), "requiere capturas")
    def test_build_dataset_from_existing_sessions(self):
        cid = "20261201T202403Z-open-f9d1e623"
        with tempfile.TemporaryDirectory() as td:
            plan = Path(td) / "plan.csv"
            pd.DataFrame([{"plan_id": "OPEN-BENIGN-01", "port": "1883", "kind": "BENIGN", "count": "40",
                           "interval": "0.5", "behavior_label": "0", "split": "dev", "capture_id": cid,
                           "status": "done"}]).to_csv(plan, index=False)
            r = build_real_dataset(ROOT, plan, Path(td) / "v2")
            self.assertEqual(r["dev_sessions"], 18)
            self.assertEqual(r["test_sessions"], 5)


if __name__ == "__main__":
    unittest.main()
