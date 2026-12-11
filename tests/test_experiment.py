import unittest
from pathlib import Path

from wifi_mqtt_agent.experiment import PROFILE_BY_PORT, _session_capture_seconds
from wifi_mqtt_agent.cli import build_parser


class ExperimentCommandTest(unittest.TestCase):
    def test_profiles_are_explicit_and_separate(self):
        self.assertEqual(PROFILE_BY_PORT[1883], ("OPEN", "MQTT_VISIBLE", False, False))
        self.assertEqual(PROFILE_BY_PORT[1884], ("AUTH", "MQTT_VISIBLE", True, False))
        self.assertEqual(PROFILE_BY_PORT[8883], ("TLS", "TLS_METADATA_ONLY", True, True))

    def test_capture_duration_has_connection_and_close_margin(self):
        self.assertEqual(_session_capture_seconds(40, 0.5), 32)
        self.assertGreaterEqual(_session_capture_seconds(1, 0), 15)

    def test_record_session_command_is_available(self):
        parser = build_parser()
        args = parser.parse_args([
            "record-session", "--interface", "9", "--port", "1883",
            "--count", "40", "--interval", "0.5",
        ])
        self.assertEqual(args.command, "record-session")
        self.assertEqual(args.port, 1883)
        self.assertEqual(args.count, 40)

    def test_credentials_are_requested_before_capture_process_starts(self):
        source = Path(__file__).parents[1] / "src" / "wifi_mqtt_agent" / "experiment.py"
        text = source.read_text(encoding="utf-8")
        prompt_position = text.index("password = getpass.getpass(")
        capture_position = text.index("capture_process = subprocess.Popen(")
        self.assertLess(prompt_position, capture_position)


if __name__ == "__main__":
    unittest.main()
