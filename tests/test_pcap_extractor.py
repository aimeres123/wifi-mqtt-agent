from __future__ import annotations

import unittest

import pandas as pd

from wifi_mqtt_agent.pcap_extractor import (
    DECODE_AS_ARGUMENTS,
    _normalise_tshark_rows,
    _parse_complete_tls_records,
    build_time_windows,
)


class PcapExtractorTest(unittest.TestCase):
    def test_decode_as_covers_lab_ports(self):
        self.assertIn("tcp.port==1883,mqtt", DECODE_AS_ARGUMENTS)
        self.assertIn("tcp.port==1884,mqtt", DECODE_AS_ARGUMENTS)
        self.assertIn("tcp.port==8883,tls", DECODE_AS_ARGUMENTS)

    def test_normalise_tshark_rows_maps_mqtt_fields(self):
        rows = [
            {
                "frame.number": "8",
                "frame.time_epoch": "1796153422.585845",
                "frame.time_relative": "0.101399",
                "frame.len": "222",
                "ip.src": "127.0.0.1",
                "ip.dst": "127.0.0.1",
                "tcp.srcport": "61504",
                "tcp.dstport": "1883",
                "tcp.stream": "0",
                "tcp.len": "168",
                "mqtt.msgtype": "3",
                "mqtt.topic": "lab/iot-demo-01/telemetry",
                "mqtt.qos": "1",
                "mqtt.msgid": "1",
                "mqtt.len": "165",
            }
        ]
        result = _normalise_tshark_rows(rows)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["mqtt_message_type"], "PUBLISH")
        self.assertEqual(result[0]["mqtt_type_code"], 3)
        self.assertEqual(result[0]["mqtt_qos"], 1)
        self.assertEqual(result[0]["destination_port"], 1883)
        self.assertEqual(result[0]["mqtt_topic"], "lab/iot-demo-01/telemetry")

    def test_parse_complete_tls_application_data_record(self):
        # TLS Application Data (23), legacy record version 0x0303, 3-byte body.
        payload = bytes.fromhex("17 03 03 00 03 61 62 63")
        records = _parse_complete_tls_records(payload)
        self.assertEqual(records, [{"content_type": 23, "length": 3, "version": 0x0303}])

    def test_parse_multiple_tls_records_in_one_tcp_payload(self):
        # ChangeCipherSpec (20) followed by Application Data (23).
        payload = bytes.fromhex("14 03 03 00 01 01 17 03 03 00 03 61 62 63")
        records = _parse_complete_tls_records(payload)
        self.assertEqual([record["content_type"] for record in records], [20, 23])
        self.assertEqual(records[1]["length"], 3)

    def test_normalise_uses_raw_tls_header_when_tshark_field_is_empty(self):
        rows = [{
            "frame.number": "10",
            "frame.time_epoch": "1796153422.5",
            "frame.time_relative": "1.0",
            "frame.len": "67",
            "ip.src": "127.0.0.1",
            "ip.dst": "127.0.0.1",
            "tcp.srcport": "61504",
            "tcp.dstport": "8883",
            "tcp.stream": "0",
            "tcp.len": "13",
            "tcp.payload": "17:03:03:00:03:61:62:63",
            "tls.record.content_type": "",
            "tls.handshake.type": "",
        }]
        result = _normalise_tshark_rows(rows)[0]
        self.assertEqual(result["tls_record_content_type"], "23")
        self.assertEqual(result["tls_record_count"], 1)
        self.assertEqual(result["tls_application_data_record_count"], 1)
        self.assertEqual(result["tls_application_data_record_bytes"], 3)
        self.assertEqual(result["tls_record_version"], "0x0303")
        self.assertEqual(result["tls_parse_source"], "raw_tls_record_header")

    def test_build_windows_aggregates_tls_application_data(self):
        rows = [{
            "timestamp_utc": "2026-12-01T20:01:24.500000+00:00",
            "relative_time_s": 0.0,
            "source_ip": "127.0.0.1",
            "source_port": 61504,
            "destination_ip": "127.0.0.1",
            "destination_port": 8883,
            "tcp_stream": "0",
            "frame_bytes": 100,
            "tcp_payload_bytes": 46,
            "mqtt_message_type": "",
            "tls_record_content_type": "23",
            "tls_handshake_type": "",
            "tls_record_count": 1,
            "tls_application_data_record_count": 1,
            "tls_application_data_record_bytes": 41,
        }]
        windows = build_time_windows(pd.DataFrame(rows), "tls-test.pcapng", window_seconds=5)
        self.assertEqual(int(windows.iloc[0]["tls_application_data_record_count"]), 1)
        self.assertEqual(int(windows.iloc[0]["tls_application_data_record_bytes"]), 41)
        self.assertEqual(int(windows.iloc[0]["tls_observed"]), 1)
        self.assertEqual(int(windows.iloc[0]["is_tls_listener_port"]), 1)

    def test_build_windows_keeps_labels_unassigned(self):
        rows = []
        for index in range(10):
            rows.append(
                {
                    "timestamp_utc": f"2026-12-01T19:30:{index:02d}+00:00",
                    "relative_time_s": float(index),
                    "source_ip": "127.0.0.1",
                    "source_port": 61504 if index % 2 == 0 else 1883,
                    "destination_ip": "127.0.0.1",
                    "destination_port": 1883 if index % 2 == 0 else 61504,
                    "tcp_stream": "0",
                    "frame_bytes": 220,
                    "tcp_payload_bytes": 168 if index % 2 == 0 else 4,
                    "mqtt_message_type": "PUBLISH" if index % 2 == 0 else "PUBACK",
                    "mqtt_topic": "lab/iot-demo-01/telemetry" if index % 2 == 0 else "",
                    "mqtt_qos": 1 if index % 2 == 0 else None,
                    "mqtt_remaining_length": 165 if index % 2 == 0 else 2,
                    "tls_record_content_type": "",
                    "tls_handshake_type": "",
                    "tls_record_count": 0,
                    "tls_application_data_record_count": 0,
                    "tls_application_data_record_bytes": 0,
                }
            )
        windows = build_time_windows(pd.DataFrame(rows), "test.pcapng", window_seconds=5)
        self.assertEqual(len(windows), 2)
        self.assertEqual(int(windows["mqtt_publish_count"].sum()), 5)
        self.assertEqual(int(windows["mqtt_puback_count"].sum()), 5)
        self.assertEqual(int(windows["mqtt_qos1_publish_count"].sum()), 5)
        self.assertTrue((windows["label_suspicious"] == "").all())
        self.assertTrue((windows["label_status"] == "unlabeled_requires_scenario_log").all())
        self.assertTrue((windows["broker_port"] == 1883).all())


if __name__ == "__main__":
    unittest.main()
