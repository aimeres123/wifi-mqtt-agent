import ssl
import socket
import threading
import unittest
from pathlib import Path

from wifi_mqtt_agent.explain_check import validate_findings, check_finding
from wifi_mqtt_agent.findings import make_finding
from wifi_mqtt_agent.resumption_lab import run_resumption_client
from wifi_mqtt_agent.wifi_posture import parse_snapshot, classify

EN = "    SSID                   : Lab\n    BSSID                  : aa:bb\n    Radio type             : 802.11ax\n    Authentication         : WPA2-Personal\n    Cipher                 : CCMP\n"
ES = "    SSID                   : Lab\n    Tipo de radio          : 802.11ac\n    Autenticación          : WPA3-Personal\n    Cifrado                : CCMP\n"
CERTS = Path(__file__).resolve().parents[1] / "certs"


class WifiTests(unittest.TestCase):
    def test_english(self):
        self.assertEqual(classify(parse_snapshot(EN))[0], "WIFI_WPA2")

    def test_spanish(self):
        self.assertEqual(classify(parse_snapshot(ES))[0], "WIFI_WPA3")

    def test_open_and_unknown(self):
        self.assertEqual(classify({"auth": "Open"})[0], "WIFI_OPEN")
        self.assertEqual(classify({})[0], "WIFI_UNKNOWN")


class ExplainCheckTests(unittest.TestCase):
    def test_valid_findings_pass(self):
        f = [make_finding("c", "TLS_RESUMPTION_OBSERVED", "pre_shared_key", "pendiente de verificar componente"),
             make_finding("c", "CVE_2025_66442_NOT_ASSESSABLE", "sin binario", "no verificable"),
             make_finding("c", "WIFI_WPA2", "Autenticación WPA2-Personal")]
        self.assertEqual(validate_findings(f)["findings_with_problems"], 0)

    def test_detects_overclaim(self):
        f = make_finding("c", "TLS_RESUMPTION_OBSERVED", "pre_shared_key", "observado")
        self.assertTrue(check_finding(f))


@unittest.skipUnless((CERTS / "server.crt").exists(), "requiere certs de laboratorio")
class ResumptionLabTests(unittest.TestCase):
    def test_client_resumes_session(self):
        sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        sctx.minimum_version = ssl.TLSVersion.TLSv1_3
        sctx.load_cert_chain(CERTS / "server.crt", CERTS / "server.key")
        srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(5)
        port = srv.getsockname()[1]

        def serve():
            for _ in range(3):
                c, _ = srv.accept()
                try:
                    with sctx.wrap_socket(c, server_side=True) as t:
                        t.recv(64); t.sendall(b"\x20\x02\x00\x00")
                        t.settimeout(1)
                        try: t.recv(1)
                        except Exception: pass
                except Exception:
                    pass
        th = threading.Thread(target=serve, daemon=True); th.start()
        res = run_resumption_client("127.0.0.1", port, str(CERTS / "ca.crt"), "u", "p", 3)
        self.assertFalse(res[0]["session_reused"])
        self.assertTrue(res[1]["session_reused"])
        srv.close()


if __name__ == "__main__":
    unittest.main()
