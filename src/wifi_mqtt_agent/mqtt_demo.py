"""Publicador benigno de mensajes de prueba MQTT para el laboratorio local."""

from __future__ import annotations

import getpass
import json
import time
import uuid
from datetime import datetime, timezone
from typing import Any


def publish_demo(
    host: str = "127.0.0.1",
    port: int = 1883,
    count: int = 20,
    interval: float = 0.5,
    use_tls: bool = False,
    ca_file: str | None = None,
    username: str | None = None,
    password: str | None = None,
) -> dict[str, Any]:
    try:
        import paho.mqtt.client as mqtt
    except ImportError as exc:
        raise RuntimeError("Falta paho-mqtt. Instale las dependencias con: pip install -e .") from exc

    if count < 1 or interval < 0:
        raise ValueError("count debe ser >= 1 e interval debe ser >= 0")

    client_id = f"iot-demo-{uuid.uuid4().hex[:8]}"
    client = mqtt.Client(
        callback_api_version=mqtt.CallbackAPIVersion.VERSION2,
        client_id=client_id,
        protocol=mqtt.MQTTv311,
    )
    if use_tls:
        if not ca_file:
            raise ValueError("Para TLS debe proporcionarse --ca-file")
        client.tls_set(ca_certs=ca_file)
    if username:
        if password is None:
            password = getpass.getpass(f"Contraseña MQTT para {username}: ")
        client.username_pw_set(username, password)
    elif password is not None:
        raise ValueError("No se puede proporcionar --password sin --username")

    connected = {"ok": False, "reason": None}
    published_count = 0

    def on_connect(_client, _userdata, _flags, reason_code, _properties):
        connected["ok"] = reason_code == 0
        connected["reason"] = str(reason_code)

    client.on_connect = on_connect
    client.connect(host, port, keepalive=30)
    client.loop_start()
    try:
        deadline = time.time() + 8
        while not connected["ok"] and time.time() < deadline:
            if connected["reason"] is not None and not connected["ok"]:
                raise ConnectionError(f"El broker rechazó la conexión: {connected['reason']}")
            time.sleep(0.1)
        if not connected["ok"]:
            raise TimeoutError("No se recibió CONNACK del broker en 8 segundos")

        for index in range(count):
            payload = {
                "device_id": "iot-demo-01",
                "test_type": "mqtt-connectivity",
                "sequence": index + 1,
                "message": "Mensaje MQTT de prueba",
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            }
            info = client.publish("lab/iot-demo-01/test", json.dumps(payload), qos=1)
            info.wait_for_publish(timeout=5)
            if not info.is_published():
                raise TimeoutError(f"No se confirmó la publicación {index + 1}")
            published_count += 1
            print(f"[{index + 1}/{count}] Publicado: {payload}")
            if interval:
                time.sleep(interval)
    finally:
        client.disconnect()
        client.loop_stop()

    return {
        "client_id": client_id,
        "published_count": published_count,
        # Cada publicación se contabiliza después de wait_for_publish() y
        # is_published(); con QoS 1 esto significa que se recibió PUBACK.
        "confirmed_count": published_count,
        "qos": 1,
        "topic": "lab/iot-demo-01/test",
        "connected": bool(connected["ok"]),
    }
