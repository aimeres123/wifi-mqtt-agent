import struct
import unittest

from wifi_mqtt_agent.agent import mqtt_connect_info
from wifi_mqtt_agent.findings import CATALOG, SEVERITY_ORDER, make_finding, sort_findings
from wifi_mqtt_agent.tls_inspect import parse_hello


def build_client_hello(psk: bool) -> bytes:
    ext = struct.pack(">HH", 43, 5) + bytes([4]) + struct.pack(">HH", 0x0304, 0x0303)
    if psk:
        ext += struct.pack(">HH", 41, 4) + b"\x00\x00\x00\x00"
    body = (b"\x03\x03" + b"\x00" * 32 + b"\x00" + struct.pack(">H", 2) + struct.pack(">H", 0x1302)
            + b"\x01\x00" + struct.pack(">H", len(ext)) + ext)
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs


class TlsInspectTests(unittest.TestCase):
    def test_client_hello_without_psk(self):
        h = parse_hello(build_client_hello(False))
        self.assertEqual(h["kind"], "ClientHello")
        self.assertFalse(h["psk_offered"])
        self.assertEqual(h["versions"], ["TLS1.3", "TLS1.2"])

    def test_client_hello_with_psk_flags_resumption(self):
        self.assertTrue(parse_hello(build_client_hello(True))["psk_offered"])

    def test_garbage_returns_none(self):
        self.assertIsNone(parse_hello(b"\x00\x01\x02"))
        self.assertIsNone(parse_hello(b""))


class MqttConnectTests(unittest.TestCase):
    def _connect(self, flags):
        var = b"\x00\x04MQTT\x04" + bytes([flags]) + b"\x00\x3c"
        payload = var + b"\x00\x02id"
        return b"\x10" + bytes([len(payload)]) + payload

    def test_without_credentials(self):
        self.assertEqual(mqtt_connect_info(self._connect(0x02)), {"username": False, "password": False})

    def test_with_credentials(self):
        self.assertEqual(mqtt_connect_info(self._connect(0xC2)), {"username": True, "password": True})

    def test_not_connect(self):
        self.assertIsNone(mqtt_connect_info(b"\x30\x02ab"))


class FindingsTests(unittest.TestCase):
    def test_catalog_severities_valid(self):
        for c in CATALOG.values():
            self.assertIn(c["severity"], SEVERITY_ORDER)

    def test_sorted_by_severity(self):
        f = [make_finding("a", "TLS_NO_RESUMPTION", "x"), make_finding("b", "MQTT_PLAINTEXT_NO_AUTH", "y"),
             make_finding("c", "TLS_LEGACY_VERSION", "z")]
        self.assertEqual([x.severity for x in sort_findings(f)], ["CRITICA", "MEDIA", "INFO"])


if __name__ == "__main__":
    unittest.main()


class BehaviorFindingsScopeTests(unittest.TestCase):
    """Los hallazgos de comportamiento solo deben salir de las capturas analizadas."""

    def test_only_requested_captures_are_evaluated(self):
        from pathlib import Path
        from wifi_mqtt_agent.agent import behavior_findings

        features = Path(__file__).resolve().parents[1] / "data" / "processed" / "experiments" / "real_session_features.csv"
        todos = behavior_findings(features)
        self.assertTrue(todos, "el dataset del proyecto debe tener hallazgos de comportamiento")
        self.assertEqual(behavior_findings(features, {"captura-que-no-existe"}), [])
        una = todos[0].capture
        solo_una = behavior_findings(features, {una})
        self.assertTrue(solo_una)
        self.assertTrue(all(f.capture == una for f in solo_una))
