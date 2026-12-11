"""Registro reproducible de sesiones benignas del laboratorio MQTT local."""

from __future__ import annotations

import getpass
import json
import math
import socket
import subprocess
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pandas as pd

from .capture import find_tshark
from .mqtt_demo import publish_demo
from .pcap_extractor import extract_pcap

PROFILE_BY_PORT = {
    1883: ("OPEN", "MQTT_VISIBLE", False, False),
    1884: ("AUTH", "MQTT_VISIBLE", True, False),
    8883: ("TLS", "TLS_METADATA_ONLY", True, True),
}


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _timestamp(value: datetime) -> str:
    return value.isoformat(timespec="milliseconds")


def _check_local_broker(host: str, port: int, timeout: float = 2.0) -> None:
    if host not in {"127.0.0.1", "localhost", "::1"}:
        raise ValueError("El registrador de experimentos solo admite brokers locales (localhost/loopback).")
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return
    except OSError as exc:
        raise ConnectionError(
            f"No hay un broker escuchando en {host}:{port}. Inicie Mosquitto con la configuración del escenario."
        ) from exc


def _session_capture_seconds(count: int, interval: float) -> int:
    # Tiempo para conexión + publicaciones + margen de cierre TCP/TLS.
    return max(15, math.ceil(count * interval + 12))


def record_benign_session(
    *,
    interface: str,
    port: int,
    count: int,
    interval: float,
    username: str | None = None,
    ca_file: str | None = None,
    host: str = "127.0.0.1",
    window_seconds: int = 5,
    tshark_path: str | None = None,
    root: str | Path | None = None,
    password: str | None = None,
) -> dict[str, Any]:
    """Capture and publish one known-benign MQTT test-message session.

    This command records normal generated MQTT test messages only. It does not create
    attack traffic and deliberately does not assign a suspicious label.
    """
    if port not in PROFILE_BY_PORT:
        raise ValueError("El puerto debe ser 1883 (OPEN), 1884 (AUTH) o 8883 (TLS).")
    if count < 1 or count > 10000:
        raise ValueError("count debe estar entre 1 y 10000.")
    if interval < 0 or interval > 60:
        raise ValueError("interval debe estar entre 0 y 60 segundos.")
    if window_seconds < 1 or window_seconds > 300:
        raise ValueError("window_seconds debe estar entre 1 y 300.")

    profile, visibility, requires_auth, requires_tls = PROFILE_BY_PORT[port]
    if requires_auth and not username:
        raise ValueError(f"El perfil {profile} requiere --username.")
    if not requires_auth and username:
        raise ValueError("El perfil OPEN del puerto 1883 no debe recibir --username.")
    if requires_tls and not ca_file:
        raise ValueError("El perfil TLS requiere --ca-file para validar el certificado del broker.")
    if not requires_tls and ca_file:
        raise ValueError("--ca-file solo corresponde al perfil TLS del puerto 8883.")
    if ca_file and not Path(ca_file).is_file():
        raise FileNotFoundError(f"No existe el certificado CA: {ca_file}")

    _check_local_broker(host, port)

    # Solicitar credenciales antes de iniciar TShark. Si el prompt apareciera
    # después de arrancar la captura, el tiempo que tarde el usuario en
    # escribir la contraseña consumiría parte de la ventana de captura y
    # podría dejar fuera las últimas publicaciones y el DISCONNECT.
    if requires_auth and password is None:
        password = getpass.getpass(f"Contraseña MQTT para {username}: ")
    if requires_auth and not password:
        raise ValueError("La contraseña MQTT no puede estar vacía.")

    root_path = Path(root).resolve() if root else Path.cwd().resolve()
    raw_dir = root_path / "data" / "raw" / "sessions"
    processed_dir = root_path / "data" / "processed" / "captures"
    experiment_dir = root_path / "data" / "processed" / "experiments"
    raw_dir.mkdir(parents=True, exist_ok=True)
    processed_dir.mkdir(parents=True, exist_ok=True)
    experiment_dir.mkdir(parents=True, exist_ok=True)

    started = _utc_now()
    capture_id = f"{started.strftime('%Y%m%dT%H%M%SZ')}-{profile.lower()}-{uuid.uuid4().hex[:8]}"
    pcap_path = raw_dir / f"{capture_id}.pcapng"
    tshark = find_tshark(tshark_path)
    capture_seconds = _session_capture_seconds(count, interval)
    bpf = f"tcp port {port}"
    command = [
        tshark,
        "-i", str(interface),
        "-f", bpf,
        "-a", f"duration:{capture_seconds}",
        "-w", str(pcap_path),
    ]

    print(f"Sesión: {capture_id}")
    print(f"Perfil: {profile} | broker: {host}:{port} | duración de captura: {capture_seconds}s")
    print("Iniciando TShark; se generarán únicamente mensajes MQTT de prueba benignos.")
    capture_process = subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    publisher_result: dict[str, Any] | None = None
    capture_output = ""
    try:
        # Se espera a que TShark avise que ya está capturando. En algunos PC
        # tarda varios segundos y, si se publica antes, la captura queda vacía.
        for linea in capture_process.stdout:
            capture_output += linea
            if "Capturing on" in linea:
                break
        if capture_process.poll() is not None:
            resto, _ = capture_process.communicate()
            capture_output += resto
            raise RuntimeError(f"TShark terminó antes de publicar. Salida: {capture_output.strip()}")
        time.sleep(0.5)

        publisher_result = publish_demo(
            host=host,
            port=port,
            count=count,
            interval=interval,
            use_tls=requires_tls,
            ca_file=ca_file,
            username=username,
            password=password,
        )
        try:
            resto, _ = capture_process.communicate(timeout=capture_seconds + 15)
            capture_output += resto
        except subprocess.TimeoutExpired:
            capture_process.kill()
            capture_output, _ = capture_process.communicate()
            raise TimeoutError("TShark excedió el tiempo máximo de captura.")
        if capture_process.returncode != 0:
            raise RuntimeError(f"TShark terminó con código {capture_process.returncode}: {capture_output.strip()}")
    finally:
        if capture_process.poll() is None:
            capture_process.terminate()
            try:
                capture_process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                capture_process.kill()
                capture_process.wait(timeout=5)

    if not pcap_path.is_file() or pcap_path.stat().st_size == 0:
        raise RuntimeError("La captura no se creó o quedó vacía. Revise la interfaz Npcap y los permisos.")

    try:
        extraction = extract_pcap(pcap_path, processed_dir, window_seconds, tshark_path)
    except ValueError as exc:
        if "no contiene paquetes interpretables en los puertos del laboratorio" not in str(exc).casefold():
            raise
        published = int((publisher_result or {}).get("published_count", 0))
        raise RuntimeError(
            f"{exc}. El publicador confirmó {published}/{count} publicaciones MQTT con QoS 1. "
            f"TShark capturó en la interfaz '{interface}' mientras el destino era {host}:{port}. "
            "Para una prueba dirigida a 127.0.0.1 seleccione Npcap Loopback Adapter "
            "(normalmente \\Device\\NPF_Loopback), no la tarjeta Wi-Fi o Ethernet. "
            "Consulte las interfaces con 'tshark -D' y repita la prueba."
        ) from exc
    windows_path = Path(extraction["outputs"]["windows_csv"])
    windows = pd.read_csv(windows_path)
    windows.insert(0, "capture_id", capture_id)
    windows.insert(1, "security_profile", profile)
    windows.insert(2, "application_visibility", visibility)
    windows["session_class"] = "BENIGN_TELEMETRY"
    windows["behavior_label"] = 0
    windows["behavior_label_status"] = "known_benign_generated_session"
    enriched_windows_path = processed_dir / f"{capture_id}.experiment_windows.csv"
    windows.to_csv(enriched_windows_path, index=False, encoding="utf-8-sig")

    finished = _utc_now()
    session = {
        "capture_id": capture_id,
        "started_at_utc": _timestamp(started),
        "finished_at_utc": _timestamp(finished),
        "security_profile": profile,
        "application_visibility": visibility,
        "session_class": "BENIGN_TELEMETRY",
        "behavior_label": 0,
        "host": host,
        "port": port,
        "interface": str(interface),
        "count_requested": count,
        "interval_seconds": interval,
        "capture_duration_seconds": capture_seconds,
        "username_used": bool(username),
        "credential_prompted_before_capture": bool(requires_auth),
        "tls_enabled": requires_tls,
        "certificate_verification": "CA file used" if requires_tls else "not applicable",
        "pcap_path": str(pcap_path),
        "packets_csv": extraction["outputs"]["packets_csv"],
        "windows_csv": extraction["outputs"]["windows_csv"],
        "experiment_windows_csv": str(enriched_windows_path),
        "manifest_json": extraction["outputs"]["manifest_json"],
        "packet_rows": extraction["packet_rows"],
        "mqtt_decoded_packet_rows": extraction["mqtt_decoded_packet_rows"],
        "tls_application_data_record_count": extraction.get("tls_application_data_record_count", 0),
        "tls_application_data_record_bytes": extraction.get("tls_application_data_record_bytes", 0),
        "publisher": publisher_result,
        "label_note": "Known-benign generated MQTT test messages. Security profile is a separate dimension; do not interpret OPEN as a behavioral attack label.",
    }
    session_json = experiment_dir / f"{capture_id}.session.json"
    session_json.write_text(json.dumps(session, indent=2, ensure_ascii=False), encoding="utf-8")
    session["session_json"] = str(session_json)

    log_path = experiment_dir / "sessions.csv"
    pd.DataFrame([session]).to_csv(
        log_path,
        mode="a",
        header=not log_path.exists(),
        index=False,
        encoding="utf-8-sig" if not log_path.exists() else "utf-8",
    )
    print("\nSesión registrada correctamente.")
    print(f"PCAPNG: {pcap_path}")
    print(f"Ventanas enriquecidas: {enriched_windows_path}")
    print(f"Registro de sesiones: {log_path}")
    print(f"Paquetes: {extraction['packet_rows']} | MQTT: {extraction['mqtt_decoded_packet_rows']} | TLS app data: {extraction.get('tls_application_data_record_count', 0)}")
    return session
