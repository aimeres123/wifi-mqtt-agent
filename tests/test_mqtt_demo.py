from __future__ import annotations

import json
import sys
import types

from wifi_mqtt_agent.mqtt_demo import publish_demo


def test_demo_publishes_neutral_mqtt_messages_without_environmental_measurements(monkeypatch) -> None:
    published = []

    class FakePublishInfo:
        def wait_for_publish(self, timeout=None):
            return None

        def is_published(self):
            return True

    class FakeClient:
        def __init__(self, **kwargs):
            self.on_connect = None

        def connect(self, host, port, keepalive=30):
            return 0

        def loop_start(self):
            self.on_connect(self, None, {}, 0, None)

        def publish(self, topic, payload, qos=0):
            published.append((topic, json.loads(payload), qos))
            return FakePublishInfo()

        def disconnect(self):
            return 0

        def loop_stop(self):
            return None

    fake_client_module = types.ModuleType("paho.mqtt.client")
    fake_client_module.Client = FakeClient
    fake_client_module.CallbackAPIVersion = types.SimpleNamespace(VERSION2=2)
    fake_client_module.MQTTv311 = 4
    fake_mqtt_module = types.ModuleType("paho.mqtt")
    fake_mqtt_module.client = fake_client_module
    fake_paho_module = types.ModuleType("paho")
    fake_paho_module.mqtt = fake_mqtt_module
    monkeypatch.setitem(sys.modules, "paho", fake_paho_module)
    monkeypatch.setitem(sys.modules, "paho.mqtt", fake_mqtt_module)
    monkeypatch.setitem(sys.modules, "paho.mqtt.client", fake_client_module)

    result = publish_demo(count=2, interval=0)

    assert result["published_count"] == 2
    assert result["confirmed_count"] == 2
    assert result["topic"] == "lab/iot-demo-01/test"
    assert len(published) == 2
    for topic, payload, qos in published:
        assert topic == "lab/iot-demo-01/test"
        assert qos == 1
        assert payload["device_id"] == "iot-demo-01"
        assert payload["test_type"] == "mqtt-connectivity"
        assert payload["message"] == "Mensaje MQTT de prueba"
        assert "temperature_c" not in payload
        assert "humidity_pct" not in payload
