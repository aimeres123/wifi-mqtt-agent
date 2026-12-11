from __future__ import annotations

import json

from wifi_mqtt_agent import cli


def _args() -> list[str]:
    return [
        "record-session",
        "--interface", "9",
        "--port", "1884",
        "--count", "20",
        "--interval", "1.0",
        "--host", "127.0.0.1",
        "--window-seconds", "5",
        "--username", "iot_lab",
        "--password-env", "WIFI_MQTT_AGENT_MQTT_PASSWORD",
    ]


def test_record_session_reads_password_from_environment(monkeypatch, capsys):
    monkeypatch.setenv("WIFI_MQTT_AGENT_MQTT_PASSWORD", "test-secret-value")
    calls = {}

    def fake_record_benign_session(**kwargs):
        calls.update(kwargs)
        return {"capture_id": "test-capture", "publisher": {"published_count": 20}}

    monkeypatch.setattr(cli, "record_benign_session", fake_record_benign_session)

    assert cli.main(_args()) == 0
    assert calls["password"] == "test-secret-value"
    output = capsys.readouterr().out
    assert json.loads(output)["capture_id"] == "test-capture"
    assert "test-secret-value" not in output


def test_record_session_fails_clearly_when_environment_password_is_missing(monkeypatch, capsys):
    monkeypatch.delenv("WIFI_MQTT_AGENT_MQTT_PASSWORD", raising=False)
    called = False

    def fake_record_benign_session(**kwargs):
        nonlocal called
        called = True
        return {}

    monkeypatch.setattr(cli, "record_benign_session", fake_record_benign_session)

    assert cli.main(_args()) == 2
    captured = capsys.readouterr()
    assert not called
    assert "No se encontró una contraseña no vacía" in captured.err
    assert "getpass" not in captured.err
