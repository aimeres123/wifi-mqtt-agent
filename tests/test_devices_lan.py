import socket
import struct
import threading
import unittest
from pathlib import Path

from wifi_mqtt_agent.device_inventory import (
    build_device_table, classify_device, device_findings, iter_mqtt_packets, ja3, parse_connect, parse_publish)
from wifi_mqtt_agent.explain_check import check_finding
from wifi_mqtt_agent.lan_recon import (
    lan_findings, mqtt_anonymous_probe, parse_arp, parse_ssdp_response, scan_hosts, tcp_open)

ROOT = Path(__file__).resolve().parents[1]


def connect_packet(client_id: str, level: int = 4, flags: int = 0x02, keepalive: int = 30) -> bytes:
    var = b"\x00\x04MQTT" + bytes([level, flags]) + struct.pack(">H", keepalive)
    if level == 5:
        var += b"\x00"  # propiedades vacías
    body = var + struct.pack(">H", len(client_id)) + client_id.encode()
    return b"\x10" + bytes([len(body)]) + body


def publish_packet(topic: str, payload: bytes, qos: int = 0) -> bytes:
    body = struct.pack(">H", len(topic)) + topic.encode() + (b"\x00\x01" if qos else b"") + payload
    return bytes([0x30 | (qos << 1), len(body)]) + body


def client_hello(grease: bool = False, psk: bool = False) -> bytes:
    exts = b""
    if grease:
        exts += struct.pack(">HH", 0x0A0A, 0)
    exts += struct.pack(">HH", 43, 3) + bytes([2]) + struct.pack(">H", 0x0304)
    exts += struct.pack(">HHH", 10, 4, 2) + struct.pack(">H", 29)
    exts += struct.pack(">HH", 11, 2) + bytes([1, 0])
    if psk:
        exts += struct.pack(">HH", 41, 4) + b"\x00" * 4
    suites = (struct.pack(">H", 0x0A0A) if grease else b"") + struct.pack(">HH", 0x1302, 0x1301)
    body = (b"\x03\x03" + b"\x00" * 32 + b"\x00" + struct.pack(">H", len(suites)) + suites + b"\x01\x00"
            + struct.pack(">H", len(exts)) + exts)
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs


class MqttParsingTests(unittest.TestCase):
    def test_connect_v311_and_v5(self):
        for level in (4, 5):
            pkt = connect_packet("cam-lobby-7f3a", level=level, flags=0xC2, keepalive=45)
            (t, f, body), = list(iter_mqtt_packets(pkt))
            c = parse_connect(body)
            self.assertEqual((t, f), (1, 0))
            self.assertEqual((c["client_id"], c["level"], c["keepalive_s"], c["username"]), ("cam-lobby-7f3a", level, 45, True))

    def test_two_packets_in_one_segment(self):
        seg = connect_packet("abc12345") + publish_packet("lab/x/telemetry", b"1234567890", qos=1)
        kinds = [t for t, _, _ in iter_mqtt_packets(seg)]
        self.assertEqual(kinds, [1, 3])
        pub = parse_publish(*list(iter_mqtt_packets(seg))[1][1:])
        self.assertEqual((pub["topic"], pub["payload_bytes"], pub["qos"]), ("lab/x/telemetry", 10, 1))

    def test_garbage_is_ignored(self):
        self.assertEqual(list(iter_mqtt_packets(b"\x00\x00")), [])
        self.assertIsNone(parse_connect(b"\x00\x04XXXX"))


class FingerprintAndClassifyTests(unittest.TestCase):
    def test_ja3_ignores_grease_and_psk_by_default(self):
        self.assertEqual(ja3(client_hello())[1], ja3(client_hello(grease=True))[1])
        self.assertEqual(ja3(client_hello())[1], ja3(client_hello(psk=True))[1])
        self.assertNotEqual(ja3(client_hello())[1], ja3(client_hello(psk=True), stable=False)[1])

    def test_ja3_rejects_non_hello(self):
        self.assertIsNone(ja3(b"\x17\x03\x03\x00\x05hello"))

    def test_classify_by_topic_and_size(self):
        self.assertEqual(classify_device(["home/cam1/snapshot"], 90)[0], "cámara / video")
        self.assertEqual(classify_device(["lab/iot-demo-01/telemetry"], 136)[0], "sensor ambiental")
        self.assertEqual(classify_device(["x/y"], 5000)[0], "emisor de cargas grandes (posible multimedia)")
        self.assertEqual(classify_device(["x/y"], 20)[0], "no clasificado")

    def test_generic_client_id_finding_passes_validator(self):
        rows = [{"capture": "c1", "client_id": "esp32", "port": 1883},
                {"capture": "c2", "client_id": "cam-lobby-7f3a", "port": 1883},
                {"capture": "c3", "client_id": "ab", "port": 1884}]
        fnd = device_findings(rows)
        self.assertEqual(sorted(f.capture for f in fnd), ["c1", "c3"])
        self.assertTrue(all(not check_finding(f) for f in fnd))


@unittest.skipUnless((ROOT / "data" / "raw" / "sessions").exists(), "sin capturas reales")
class RealCaptureTests(unittest.TestCase):
    def test_real_plaintext_capture_yields_client_with_publishes(self):
        f = next(iter(sorted((ROOT / "data" / "raw").glob("mqtt-insecure-1883.pcapng"))), None)
        if f is None:
            self.skipTest("falta mqtt-insecure-1883.pcapng")
        rows = build_device_table(f)
        self.assertEqual(len(rows), 1)
        self.assertTrue(rows[0]["client_id"])
        self.assertGreater(rows[0]["publishes"], 0)

    def test_real_tls_capture_has_fingerprint_not_client_id(self):
        f = ROOT / "data" / "raw" / "mqtt-tls-8883.pcapng"
        if not f.exists():
            self.skipTest("falta mqtt-tls-8883.pcapng")
        r = build_device_table(f)[0]
        self.assertEqual(r["client_id"], "")
        self.assertEqual(len(r["tls_ja3"]), 32)


ARP_EN = """Interface: 192.168.1.20 --- 0x9
  Internet Address      Physical Address      Type
  192.168.1.1           aa-bb-cc-dd-ee-01     dynamic
  192.168.1.77          aa-bb-cc-dd-ee-02     dynamic
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static
  8.8.8.8               aa-bb-cc-dd-ee-03     dynamic
"""
ARP_ES = """Interfaz: 192.168.1.20 --- 0x9
  Dirección de Internet  Dirección física      Tipo
  192.168.1.1            aa-bb-cc-dd-ee-01     dinámico
  239.255.255.250        01-00-5e-7f-ff-fa     estático
"""


class LanTests(unittest.TestCase):
    def test_parse_arp_filters_non_private_and_multicast(self):
        self.assertEqual([h["ip"] for h in parse_arp(ARP_EN)], ["192.168.1.1", "192.168.1.77"])
        self.assertEqual([h["ip"] for h in parse_arp(ARP_ES)], ["192.168.1.1"])

    def test_parse_ssdp(self):
        r = parse_ssdp_response(b"HTTP/1.1 200 OK\r\nSERVER: Linux UPnP/1.0\r\nLOCATION: http://192.168.1.1:80/d.xml\r\nST: upnp:rootdevice\r\n\r\n")
        self.assertEqual((r["server"], r["st"]), ("Linux UPnP/1.0", "upnp:rootdevice"))

    def _broker(self, connack_code: int):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(5)

        def handle(conn):
            with conn:
                conn.settimeout(2)
                try:
                    if conn.recv(256):
                        conn.sendall(bytes([0x20, 0x02, 0x00, connack_code]))
                        conn.recv(8)
                except OSError:
                    pass

        def serve():
            while True:
                try:
                    conn, _ = srv.accept()
                except OSError:
                    return
                threading.Thread(target=handle, args=(conn,), daemon=True).start()

        threading.Thread(target=serve, daemon=True).start()
        self.addCleanup(srv.close)
        return srv.getsockname()[1]

    def test_anonymous_broker_is_critical(self):
        port = self._broker(0)
        self.assertTrue(tcp_open("127.0.0.1", port))
        self.assertEqual(mqtt_anonymous_probe("127.0.0.1", port), 0)
        res = scan_hosts([{"ip": "127.0.0.1", "mac": "x"}], ports={port: "plain"}, probe_anonymous=True)
        fnd = lan_findings(res)
        self.assertEqual([f.finding_id for f in fnd], ["LAN_MQTT_ANONYMOUS_ACCEPTED"])
        self.assertEqual(fnd[0].severity, "CRITICA")
        self.assertFalse(check_finding(fnd[0]))

    def test_broker_requiring_auth_is_plaintext_high(self):
        port = self._broker(5)
        res = scan_hosts([{"ip": "127.0.0.1", "mac": "x"}], ports={port: "plain"}, probe_anonymous=True)
        fnd = lan_findings(res)
        self.assertEqual([f.finding_id for f in fnd], ["LAN_MQTT_PLAINTEXT_PORT_OPEN"])
        self.assertIn("CONNACK 5", fnd[0].evidence)

    def test_closed_port_yields_nothing(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        self.assertEqual(lan_findings(scan_hosts([{"ip": "127.0.0.1", "mac": "x"}], ports={port: "plain"})), [])


if __name__ == "__main__":
    unittest.main()
