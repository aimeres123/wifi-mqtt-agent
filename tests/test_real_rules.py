import unittest
import pandas as pd

from wifi_mqtt_agent.real_rules import evaluate_real_rules


class RealRulesTest(unittest.TestCase):

    def setUp(self):
        self.events = pd.DataFrame([
            {
                "capture_id": "benign",
                "max_publish_rate_per_minute_5s": 240,
                "mean_intra_stream_publish_interval_ms": 250,
                "connection_count": 1,
                "connections_per_minute": 2.7,
                "mean_flow_observed_duration_s": 10.0,
            },
            {
                "capture_id": "A1",
                "max_publish_rate_per_minute_5s": 480,
                "mean_intra_stream_publish_interval_ms": 50.9,
                "connection_count": 1,
                "connections_per_minute": 2.0,
                "mean_flow_observed_duration_s": 2.1,
            },
            {
                "capture_id": "A2",
                "max_publish_rate_per_minute_5s": 72,
                "mean_intra_stream_publish_interval_ms": 200,
                "connection_count": 5,
                "connections_per_minute": 10.0,
                "mean_flow_observed_duration_s": 0.7,
            },
        ])

    def test_detects_benign_a1_and_a2(self):
        result = evaluate_real_rules(self.events)

        self.assertEqual(result["rule_alert"].tolist(), [0, 1, 1])
        self.assertEqual(
            result["rule_reasons"].tolist(),
            [
                "NO_RULE_TRIGGERED",
                "HIGH_PUBLISH_FREQUENCY",
                "FREQUENT_SHORT_CONNECTIONS",
            ],
        )

    def test_does_not_modify_original_dataframe(self):
        original = self.events.copy(deep=True)

        evaluate_real_rules(self.events)

        pd.testing.assert_frame_equal(self.events, original)

    def test_missing_features_raise_error(self):
        incomplete = self.events.drop(columns=["connection_count"])

        with self.assertRaises(ValueError):
            evaluate_real_rules(incomplete)

    def test_invalid_numeric_values_raise_error(self):
        invalid = self.events.copy()
        invalid["connection_count"] = invalid["connection_count"].astype(object)
        invalid.loc[0, "connection_count"] = "invalid"

        with self.assertRaises(ValueError):
            evaluate_real_rules(invalid)

    def test_empty_dataframe_raises_error(self):
        with self.assertRaises(ValueError):
            evaluate_real_rules(pd.DataFrame())


if __name__ == "__main__":
    unittest.main()
