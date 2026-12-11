from __future__ import annotations

import pandas as pd

from wifi_mqtt_agent.web_metrics import summarize_execution_metrics


def test_summary_separates_messages_packets_flows_and_findings() -> None:
    capture_id = "open-demo-001"
    session = {
        "capture_id": capture_id,
        "security_profile": "OPEN",
        "port": 1883,
        "count_requested": 40,
        "packet_rows": 173,
        "mqtt_decoded_packet_rows": 83,
        "tls_enabled": False,
        "publisher": {"published_count": 40, "confirmed_count": 40, "qos": 1},
    }
    manifest = {
        "packet_rows": 173,
        "mqtt_decoded_packet_rows": 83,
        "mqtt_message_type_counts": {
            "CONNECT": 1, "CONNACK": 1, "PUBLISH": 40, "PUBACK": 40, "DISCONNECT": 1,
        },
    }
    packets = pd.DataFrame([
        {"tcp_stream": "0", "source_port": 53000, "destination_port": 1883, "mqtt_message_type": "CONNECT"},
        {"tcp_stream": "0", "source_port": 1883, "destination_port": 53000, "mqtt_message_type": "CONNACK"},
        {"tcp_stream": "0", "source_port": 53000, "destination_port": 1883, "mqtt_message_type": "PUBLISH"},
        {"tcp_stream": "0", "source_port": 1883, "destination_port": 53000, "mqtt_message_type": "PUBACK"},
    ])
    inventory = [{"capture": capture_id, "tcp_streams": 1, "tcp_packets": 90}]
    findings = pd.DataFrame([
        {"capture": capture_id, "finding_id": "MQTT_PLAINTEXT_NO_AUTH", "evidence": "1 CONNECT sin usuario"},
        {"capture": "(global)", "finding_id": "CVE_2025_66442_NOT_ASSESSABLE", "evidence": "Sin acceso al binario"},
    ])

    metrics = summarize_execution_metrics(session, manifest, packets, inventory, findings, capture_id)

    assert metrics["messages_requested"] == 40
    assert metrics["messages_published"] == 40
    assert metrics["messages_confirmed"] == 40
    assert metrics["packets_captured"] == 173
    assert metrics["mqtt_packets_decoded"] == 83
    assert metrics["tcp_flows"] == 1
    assert metrics["packets_client_to_broker"] == 2
    assert metrics["packets_broker_to_client"] == 2
    assert metrics["publish_messages_observed"] == 40
    assert metrics["puback_messages_observed"] == 40
    assert metrics["unique_findings"] == 2
    assert metrics["capture_findings"] == 1
    assert metrics["global_findings"] == 1
    assert metrics["capture_findings_with_evidence"] == 1


def test_tls_capture_can_have_zero_decoded_mqtt_while_messages_are_confirmed() -> None:
    session = {
        "capture_id": "tls-demo-001",
        "security_profile": "TLS",
        "port": 8883,
        "count_requested": 10,
        "packet_rows": 55,
        "mqtt_decoded_packet_rows": 0,
        "tls_application_data_record_count": 20,
        "tls_enabled": True,
        "publisher": {"published_count": 10, "qos": 1},
    }
    metrics = summarize_execution_metrics(session=session, manifest={"packet_rows": 55})

    assert metrics["messages_confirmed"] == 10
    assert metrics["packets_captured"] == 55
    assert metrics["mqtt_packets_decoded"] == 0
    assert metrics["tls_application_data_records"] == 20
    assert metrics["tls_enabled"] is True


def test_missing_measurements_are_not_reported_as_zero() -> None:
    metrics = summarize_execution_metrics(session={}, manifest={})

    assert metrics["messages_requested"] is None
    assert metrics["messages_confirmed"] is None
    assert metrics["packets_captured"] is None
    assert metrics["tcp_flows"] is None
    assert metrics["unique_findings"] is None


def test_empty_findings_file_means_zero_findings_not_unknown() -> None:
    metrics = summarize_execution_metrics(
        session={"capture_id": "empty", "count_requested": 5},
        findings=pd.DataFrame(columns=["capture", "finding_id", "evidence"]),
        capture_id="empty",
    )

    assert metrics["unique_findings"] == 0
    assert metrics["capture_findings"] == 0
    assert metrics["global_findings"] == 0
    assert metrics["capture_findings_with_evidence"] == 0


def test_quick_expectation_alerta_con_intervalo_corto_y_no_con_intervalo_normal() -> None:
    from wifi_mqtt_agent.web_metrics import quick_expectation

    assert "debería saltar la alerta" in quick_expectation(40, 50)
    assert "No debería aparecer la alerta" in quick_expectation(20, 500)
    assert "Sube la cantidad" in quick_expectation(10, 50)


def test_analyze_live_features_distingue_intervalo_corto_de_normal(tmp_path) -> None:
    """Con las capturas del proyecto: A1 (alta frecuencia) alerta y una sesión normal no."""
    from pathlib import Path

    from wifi_mqtt_agent.agent import live_behavior_findings

    sessions = Path(__file__).resolve().parents[1] / "data" / "raw" / "sessions"
    rapida = sessions / "A1-open-high-frequency-02.pcapng"
    normal = next(sessions.glob("20261201T202403Z-open-*.pcapng"))
    assert [f.finding_id for f in live_behavior_findings(rapida)] == ["BEHAVIOR_HIGH_PUBLISH_FREQUENCY"]
    assert live_behavior_findings(normal) == []
