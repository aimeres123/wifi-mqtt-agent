from __future__ import annotations

import hashlib
from pathlib import Path
import shutil

import pytest

from wifi_mqtt_agent.broker_setup import create_local_broker_files, migrate_default_lab_acl


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_setup_generates_configs_from_current_project_root(tmp_path: Path) -> None:
    root = tmp_path / "PC de pruebas" / "WiFi MQTT Agent"
    result = create_local_broker_files(root)

    assert Path(result["project_root"]) == root.resolve()
    auth = (root / "broker" / "mosquitto-local-auth.conf").read_text(encoding="utf-8")
    tls = (root / "broker" / "mosquitto-local-tls.conf").read_text(encoding="utf-8")

    expected_paths = {
        "password_file": (root / "broker" / "passwords.txt").resolve().as_posix(),
        "acl_file": (root / "broker" / "acl.conf").resolve().as_posix(),
    }
    for directive, expected in expected_paths.items():
        line = next(line for line in auth.splitlines() if line.startswith(directive + " "))
        assert line == f"{directive} {expected}"
        assert '"' not in line

    expected_tls_paths = {
        "cafile": (root / "certs" / "ca.crt").resolve().as_posix(),
        "certfile": (root / "certs" / "server.crt").resolve().as_posix(),
        "keyfile": (root / "certs" / "server.key").resolve().as_posix(),
    }
    for directive, expected in expected_tls_paths.items():
        line = next(line for line in tls.splitlines() if line.startswith(directive + " "))
        assert line == f"{directive} {expected}"
        assert '"' not in line
    # Mosquitto conf__parse_string toma el resto de la línea literalmente;
    # esto prueba que los espacios siguen siendo parte de la ruta y no hay comillas.
    assert "PC de pruebas/WiFi MQTT Agent/broker/passwords.txt" in auth
    assert "C:/Users/usuario_antiguo" not in auth + tls
    assert "127.0.0.1" in auth and "127.0.0.1" in tls


def test_setup_after_moving_project_updates_paths_and_preserves_secrets(tmp_path: Path) -> None:
    old_root = tmp_path / "PC antiguo" / "WiFi-MQTT-Agent"
    new_root = tmp_path / "Otro PC" / "D drive" / "WiFi-MQTT-Agent"
    create_local_broker_files(old_root)

    # Simula copiar el proyecto a otro equipo: se conservan los archivos de
    # laboratorio existentes, incluidos certificados, ACL y contraseña.
    shutil.copytree(old_root / "broker", new_root / "broker")
    shutil.copytree(old_root / "certs", new_root / "certs")
    (new_root / "broker" / "passwords.txt").write_text("credencial-laboratorio-preservada\n", encoding="utf-8")
    custom_acl = "# ACL conservada\nuser iot_lab\ntopic write demo/topic\n"
    (new_root / "broker" / "acl.conf").write_text(custom_acl, encoding="utf-8")

    protected = [
        new_root / "certs" / "ca.key",
        new_root / "certs" / "ca.crt",
        new_root / "certs" / "server.key",
        new_root / "certs" / "server.crt",
        new_root / "broker" / "passwords.txt",
    ]
    hashes_before = {path: _digest(path) for path in protected}

    result = create_local_broker_files(new_root)

    for path, digest in hashes_before.items():
        assert _digest(path) == digest
    assert (new_root / "broker" / "acl.conf").read_text(encoding="utf-8") == custom_acl

    auth = (new_root / "broker" / "mosquitto-local-auth.conf").read_text(encoding="utf-8")
    tls = (new_root / "broker" / "mosquitto-local-tls.conf").read_text(encoding="utf-8")
    assert new_root.resolve().as_posix() in auth + tls
    assert old_root.resolve().as_posix() not in auth + tls
    assert Path(result["project_root"]) == new_root.resolve()
    assert "conservados" in result["certificate_status"].lower()


def test_partial_certificate_set_fails_without_overwriting_existing_key(tmp_path: Path) -> None:
    root = tmp_path / "partial"
    cert_dir = root / "certs"
    cert_dir.mkdir(parents=True)
    sentinel = cert_dir / "ca.key"
    sentinel.write_text("do-not-overwrite", encoding="utf-8")

    with pytest.raises(RuntimeError, match="incompleto"):
        create_local_broker_files(root)

    assert sentinel.read_text(encoding="utf-8") == "do-not-overwrite"


def test_legacy_default_acl_migrates_to_neutral_test_topic_but_custom_acl_is_preserved(tmp_path: Path) -> None:
    acl = tmp_path / "broker" / "acl.conf"
    acl.parent.mkdir(parents=True)
    acl.write_text(
        "# ACL de laboratorio: el usuario solo puede publicar telemetría en su tópico.\n"
        "user iot_lab\n"
        "topic write lab/iot-demo-01/telemetry\n",
        encoding="utf-8",
    )
    assert migrate_default_lab_acl(acl) is True
    migrated = acl.read_text(encoding="utf-8")
    assert "topic write lab/iot-demo-01/test" in migrated
    assert "temperature" not in migrated.casefold()

    custom = tmp_path / "custom-acl.conf"
    custom.write_text("# ACL personalizada\nuser iot_lab\ntopic write custom/topic\n", encoding="utf-8")
    before = custom.read_text(encoding="utf-8")
    assert migrate_default_lab_acl(custom) is False
    assert custom.read_text(encoding="utf-8") == before
