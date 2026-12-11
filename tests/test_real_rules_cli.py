import json
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path

import pandas as pd

from wifi_mqtt_agent.cli import build_parser, main


class RealRulesCliTest(unittest.TestCase):

    def test_command_is_registered(self):
        args = build_parser().parse_args([
            "evaluate-real-rules",
            "--dataset", "features.csv",
            "--output-dir", "results"
        ])

        self.assertEqual(args.command, "evaluate-real-rules")
        self.assertEqual(args.dataset, "features.csv")
        self.assertEqual(args.output_dir, "results")

    def test_command_generates_results(self):
        events = pd.DataFrame([
            {
                "capture_id": "BENIGN-001",
                "behavior_label": 0,
                "max_publish_rate_per_minute_5s": 120,
                "mean_intra_stream_publish_interval_ms": 500,
                "connection_count": 1,
                "connections_per_minute": 2,
                "mean_flow_observed_duration_s": 10,
            },
            {
                "capture_id": "A1-001",
                "behavior_label": 1,
                "max_publish_rate_per_minute_5s": 480,
                "mean_intra_stream_publish_interval_ms": 50,
                "connection_count": 1,
                "connections_per_minute": 2,
                "mean_flow_observed_duration_s": 2,
            },
            {
                "capture_id": "A2-001",
                "behavior_label": 1,
                "max_publish_rate_per_minute_5s": 72,
                "mean_intra_stream_publish_interval_ms": 200,
                "connection_count": 5,
                "connections_per_minute": 10,
                "mean_flow_observed_duration_s": 0.7,
            },
        ])

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            dataset = root / "features.csv"
            output = root / "results"

            events.to_csv(dataset, index=False)

            with redirect_stdout(StringIO()):
                code = main([
                    "evaluate-real-rules",
                    "--dataset", str(dataset),
                    "--output-dir", str(output),
                ])

            self.assertEqual(code, 0)
            self.assertTrue((output / "scored_sessions.csv").is_file())
            self.assertTrue((output / "metrics.json").is_file())

            scored = pd.read_csv(output / "scored_sessions.csv")
            self.assertEqual(scored["rule_alert"].tolist(), [0, 1, 1])

            metrics = json.loads(
                (output / "metrics.json").read_text(encoding="utf-8")
            )

            self.assertEqual(metrics["true_positives"], 2)
            self.assertEqual(metrics["true_negatives"], 1)
            self.assertEqual(metrics["false_positives"], 0)
            self.assertEqual(metrics["false_negatives"], 0)
            self.assertIn("conjunto suministrado", metrics["evaluation_scope"])
            self.assertIn("evaluacion independiente", metrics["warning"])


if __name__ == "__main__":
    unittest.main()
