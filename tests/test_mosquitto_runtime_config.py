from __future__ import annotations

import ast
from pathlib import Path
import re

from wifi_mqtt_agent.broker_setup import create_local_broker_files, migrate_default_lab_acl


def _load_broker_config_function():
    """Carga solo la función pura de web_app para probarla sin instalar Streamlit."""
    source = Path(__file__).resolve().parents[1] / "src" / "wifi_mqtt_agent" / "web_app.py"
    tree = ast.parse(source.read_text(encoding="utf-8"))
    function = next(
        node for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name == "broker_config_for_port"
    )
    isolated = ast.Module(body=[function], type_ignores=[])
    namespace = {"Path": Path, "re": re, "migrate_default_lab_acl": migrate_default_lab_acl}
    exec(compile(isolated, str(source), "exec"), namespace)
    return namespace["broker_config_for_port"], namespace


def test_runtime_tls_config_does_not_quote_paths_with_spaces(tmp_path: Path) -> None:
    root = tmp_path / "Usuarios" / "Nombre de prueba" / "WiFi MQTT Agent"
    runtime = root / ".streamlit_runtime"
    create_local_broker_files(root)

    # Simula plantillas históricas que todavía contienen rutas entre comillas.
    template = root / "broker" / "mosquitto-local-tls.conf"
    template.write_text(
        "listener 8883 127.0.0.1\n"
        'password_file "C:/ruta/anterior/passwords.txt"\n'
        'acl_file "C:/ruta/anterior/acl.conf"\n'
        'cafile "C:/ruta/anterior/ca.crt"\n'
        'certfile "C:/ruta/anterior/server.crt"\n'
        'keyfile "C:/ruta/anterior/server.key"\n',
        encoding="utf-8",
    )

    function, namespace = _load_broker_config_function()
    namespace.update({"ROOT": root, "RUNTIME": runtime})
    generated = function(8883).read_text(encoding="utf-8")

    expected = {
        "password_file": (root / "broker" / "passwords.txt").resolve().as_posix(),
        "acl_file": (root / "broker" / "acl.conf").resolve().as_posix(),
        "cafile": (root / "certs" / "ca.crt").resolve().as_posix(),
        "certfile": (root / "certs" / "server.crt").resolve().as_posix(),
        "keyfile": (root / "certs" / "server.key").resolve().as_posix(),
    }
    for directive, path in expected.items():
        line = next(line for line in generated.splitlines() if line.startswith(directive + " "))
        assert line == f"{directive} {path}"
        assert '"' not in line
    assert "Nombre de prueba/WiFi MQTT Agent" in generated
    assert "ruta/anterior" not in generated


def test_runtime_config_migrates_only_the_stock_acl_before_broker_start(tmp_path: Path) -> None:
    root = tmp_path / "PC con espacios" / "WiFi MQTT Agent"
    runtime = root / ".streamlit_runtime"
    create_local_broker_files(root)
    acl = root / "broker" / "acl.conf"
    acl.write_text(
        "# ACL de laboratorio: el usuario solo puede publicar telemetría en su tópico.\n"
        "user iot_lab\n"
        "topic write lab/iot-demo-01/telemetry\n",
        encoding="utf-8",
    )

    function, namespace = _load_broker_config_function()
    namespace.update({"ROOT": root, "RUNTIME": runtime})
    function(1884)

    migrated = acl.read_text(encoding="utf-8")
    assert "topic write lab/iot-demo-01/test" in migrated
    assert "lab/iot-demo-01/telemetry" not in migrated
