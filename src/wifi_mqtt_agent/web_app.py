"""Interfaz local Streamlit para WiFi-MQTT Agent.

La interfaz es una capa de presentación/orquestación. Toda detección y evaluación
se ejecuta mediante el CLI y los módulos originales del proyecto.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any

import pandas as pd
import streamlit as st

from wifi_mqtt_agent.broker_setup import migrate_default_lab_acl
from wifi_mqtt_agent.windows_ports import is_mosquitto_executable, request_stop_mosquitto_listener
from wifi_mqtt_agent.web_metrics import quick_expectation, summarize_execution_metrics

ROOT = Path(__file__).resolve().parents[2]
RAW_DEFAULT = ROOT / "data" / "raw"
FEATURES_DEFAULT = ROOT / "data" / "processed" / "experiments" / "real_session_features.csv"
RUNTIME = ROOT / ".streamlit_runtime"
LOG_DIR = RUNTIME / "logs"
JOB_STATE = RUNTIME / "job_state.json"
BROKER_STATE = RUNTIME / "broker_state.json"
HISTORY_FILE = RUNTIME / "runs_history.json"
LAUNCH_LOCK = RUNTIME / "launch.lock"
_PROCESS_GUARD = threading.Lock()

SEVERITY_ORDER = ["CRITICA", "ALTA", "MEDIA", "BAJA", "INFO"]

st.set_page_config(
    page_title="WiFi-MQTT Agent | Consola local",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

CUSTOM_CSS = """
<style>
:root { color-scheme: dark; }
[data-testid="stAppViewContainer"] {
  background: radial-gradient(ellipse at 70% -10%, rgba(116,78,190,.16), transparent 35%), #09090d;
}
[data-testid="stHeader"] { background: rgba(9,9,13,.82); }
[data-testid="stSidebar"] {
  background: linear-gradient(180deg, #111019 0%, #0d0d13 100%);
  border-right: 1px solid rgba(154,125,220,.18);
}
[data-testid="stSidebar"] [data-testid="stMarkdownContainer"] p { color: #aaa5b7; }
.block-container { padding-top: 1.8rem; padding-bottom: 3rem; max-width: 1500px; }
h1, h2, h3 { letter-spacing: -.025em; }
h1 { color: #f6f2ff; font-weight: 760; }
h2, h3 { color: #e8e1f7; }
[data-testid="stMetric"] {
  background: linear-gradient(145deg, rgba(29,27,39,.96), rgba(18,18,25,.96));
  border: 1px solid rgba(160,130,220,.20);
  border-radius: 14px;
  padding: 16px 18px;
}
[data-testid="stMetricLabel"] { color: #aaa3bb !important; }
[data-testid="stMetricValue"] { color: #f7f3ff !important; }
[data-testid="stMetricDelta"] { color: #bca6ff !important; }
.stButton > button, .stDownloadButton > button {
  background: linear-gradient(135deg, #7853c9, #6545ac);
  color: white; border: 1px solid rgba(198,174,255,.28);
  border-radius: 10px; font-weight: 650; min-height: 2.55rem;
}
.stButton > button:hover, .stDownloadButton > button:hover {
  background: linear-gradient(135deg, #8967d8, #7557bc);
  border-color: #bba2ff; color: white;
}
.stButton > button:disabled { background: #292632; color: #777181; border-color: #383342; }
[data-testid="stDataFrame"], [data-testid="stTable"] {
  border: 1px solid rgba(160,130,220,.15); border-radius: 12px; overflow: hidden;
}
[data-testid="stExpander"] {
  border: 1px solid rgba(160,130,220,.16); border-radius: 12px; background: rgba(20,19,27,.55);
}
[data-testid="stTextInput"] input, [data-testid="stNumberInput"] input,
[data-testid="stSelectbox"] div[data-baseweb="select"] > div,
[data-testid="stTextArea"] textarea {
  background-color: #15141c !important; border-color: #393346 !important;
}
hr { border-color: rgba(160,130,220,.18); }
.small-muted { color: #8e8999; font-size: .83rem; }
.eyebrow { color: #b69aff; text-transform: uppercase; letter-spacing: .16em; font-size: .72rem; font-weight: 700; }
.hero-box {
  padding: 22px 24px; border-radius: 18px;
  background: linear-gradient(120deg, rgba(72,49,112,.48), rgba(22,21,30,.92) 55%);
  border: 1px solid rgba(168,137,238,.23); margin-bottom: 1.2rem;
}
.status-pill { color: #cbb8ff; border: 1px solid rgba(176,148,245,.3); background: rgba(113,82,177,.14); padding: 4px 9px; border-radius: 99px; font-size: .75rem; }
.purpose-note { margin: .55rem 0 1.15rem; padding: .75rem 1rem; border: 1px solid rgba(160,130,220,.20); border-left: 3px solid #8e6bd1; border-radius: 10px; background: rgba(37,31,51,.48); color: #d4cede; }
.purpose-note .purpose-label { display: block; margin-bottom: .22rem; color: #bca2f4; font-size: .68rem; font-weight: 750; letter-spacing: .11em; text-transform: uppercase; }
.purpose-note p { margin: 0; color: #d4cede; font-size: .91rem; line-height: 1.48; }
</style>
"""
st.markdown(CUSTOM_CSS, unsafe_allow_html=True)


def now_stamp() -> str:
    return datetime.now().astimezone().strftime("%Y%m%dT%H%M%S")


def now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def read_json(path: Path, fallback: Any = None) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return fallback


def write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(temp, path)


def as_path(value: str | Path) -> Path:
    return Path(str(value).strip().strip('"')).expanduser()


def safe_name(name: str) -> str:
    base = Path(name).name
    base = re.sub(r"[^A-Za-z0-9._-]+", "_", base).strip("._")
    return base or "captura"


def count_captures(folder: Path) -> tuple[int, int]:
    if not folder.exists() or not folder.is_dir():
        return 0, 0
    files = [p for p in folder.rglob("*") if p.is_file() and "discarded" not in p.parts]
    pcapng = sum(1 for p in files if p.suffix.lower() == ".pcapng")
    pcap = sum(1 for p in files if p.suffix.lower() == ".pcap")
    return pcapng, pcap


def list_capture_files(folder: Path) -> list[Path]:
    if not folder.exists() or not folder.is_dir():
        return []
    files = [p for p in folder.rglob("*") if p.is_file() and p.suffix.lower() in {".pcap", ".pcapng"}]
    return sorted(files, key=lambda p: p.stat().st_mtime, reverse=True)


def find_tshark() -> str | None:
    found = shutil.which("tshark")
    if found:
        return found
    candidates = [
        Path(r"C:\Program Files\Wireshark\tshark.exe"),
        Path(r"C:\Program Files (x86)\Wireshark\tshark.exe"),
    ]
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    return None


def list_tshark_interfaces() -> list[tuple[str, str]]:
    """Devuelve interfaces disponibles en TShark sin alterar la configuración."""
    executable = find_tshark()
    if not executable:
        return []
    try:
        completed = subprocess.run(
            [executable, "-D"], capture_output=True, text=True, timeout=15, check=True,
            shell=False,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    interfaces: list[tuple[str, str]] = []
    for line in completed.stdout.splitlines():
        match = re.match(r"\s*(\d+)\.\s+(.+?)\s*$", line)
        if match:
            interfaces.append((match.group(1), match.group(2)))
    return interfaces


def is_loopback_interface_name(value: str) -> bool:
    """Reconoce los nombres habituales del adaptador Npcap Loopback."""
    normalized = str(value).casefold().replace("\\", " ").replace("_", " ")
    return "loopback" in normalized or "bucle invertido" in normalized


def find_loopback_interface(interfaces: list[tuple[str, str]]) -> tuple[str, str] | None:
    """Prefiere el adaptador de loopback de Npcap para capturar 127.0.0.1."""
    if not interfaces:
        return None
    # NPf_Loopback es el identificador canónico de Npcap; priorizarlo evita
    # confundir interfaces Ethernet cuyo nombre descriptivo solo contenga otra cadena.
    for number, description in interfaces:
        if "npf_loopback" in description.casefold():
            return number, description
    for number, description in interfaces:
        if is_loopback_interface_name(description):
            return number, description
    return None


def local_broker_available(port: int) -> bool:
    """Comprueba exclusivamente el broker local; nunca intenta conectar a otra máquina."""
    try:
        with socket.create_connection(("127.0.0.1", int(port)), timeout=1.0):
            return True
    except OSError:
        return False


def list_lab_sessions() -> list[tuple[Path, Path, dict[str, Any]]]:
    """Lista sesiones de prueba creadas desde la interfaz."""
    root = ROOT / "results" / "web_tests"
    rows: list[tuple[Path, Path, dict[str, Any]]] = []
    if not root.is_dir():
        return rows
    for session_file in root.glob("*/data/processed/experiments/*.session.json"):
        session = read_json(session_file, {}) or {}
        if not isinstance(session, dict) or not session.get("capture_id"):
            continue
        run_root = session_file.parents[3]
        rows.append((run_root, session_file, session))
    return sorted(rows, key=lambda row: row[2].get("started_at_utc", ""), reverse=True)


def resolve_session_artifact(session: dict[str, Any], run_root: Path, key: str) -> Path:
    """Resuelve archivos de sesión aunque el proyecto haya cambiado de carpeta/PC."""
    stored = session.get(key)
    if stored:
        candidate = as_path(stored)
        if candidate.is_file():
            return candidate

    capture_id = str(session.get("capture_id", "")).strip()
    fallbacks = {
        "pcap_path": run_root / "data" / "raw" / "sessions" / f"{capture_id}.pcapng",
        "packets_csv": run_root / "data" / "processed" / "captures" / f"{capture_id}.packets.csv",
        "windows_csv": run_root / "data" / "processed" / "captures" / f"{capture_id}.windows.csv",
        "manifest_json": run_root / "data" / "processed" / "captures" / f"{capture_id}.manifest.json",
        "experiment_windows_csv": run_root / "data" / "processed" / "captures" / f"{capture_id}.experiment_windows.csv",
    }
    fallback = fallbacks.get(key)
    return fallback if fallback is not None else as_path(stored or "")


def find_lab_session_for_analysis(record: dict[str, Any]) -> tuple[Path, Path, dict[str, Any]] | None:
    """Relaciona un análisis con la sesión local que originó su PCAPNG."""
    source = str(record.get("source_file") or "").replace("\\", "/")
    capture_id = Path(source.rsplit("/", 1)[-1]).stem if source else ""
    if not capture_id:
        return None
    for run_root, session_path, session in list_lab_sessions():
        if str(session.get("capture_id", "")) == capture_id:
            return run_root, session_path, session
    # Compatibilidad con sesiones anteriores guardadas en data/ del proyecto.
    legacy = ROOT / "data" / "processed" / "experiments" / f"{capture_id}.session.json"
    if legacy.is_file():
        session = read_json(legacy, {}) or {}
        return ROOT, legacy, session
    return None


def read_packet_frame(session: dict[str, Any], run_root: Path) -> tuple[Path, pd.DataFrame]:
    path = resolve_session_artifact(session, run_root, "packets_csv")
    if not path.is_file():
        return path, pd.DataFrame()
    try:
        return path, pd.read_csv(path, encoding="utf-8-sig").fillna("")
    except Exception:
        return path, pd.DataFrame()


def latest_synthetic_evaluation() -> Path | None:
    root = ROOT / "results" / "web_runs"
    candidates = [p for p in root.glob("evaluacion_sintetica_*") if (p / "test_scored.csv").is_file()]
    return max(candidates, key=lambda p: p.stat().st_mtime) if candidates else None


def localized_history_frame(history: list[dict[str, Any]], limit: int = 30) -> pd.DataFrame:
    """Presenta el historial técnico con nombres y estados en español."""
    if not history:
        return pd.DataFrame()
    frame = pd.DataFrame(history[:limit]).rename(columns={
        "job_id": "Identificador", "mode": "Tipo de tarea", "label": "Descripción",
        "status": "Estado", "return_code": "Código de salida", "started_at": "Inicio",
        "finished_at": "Fin", "output_dir": "Carpeta de resultados", "source_file": "Archivo de origen",
    })
    if "Tipo de tarea" in frame:
        frame["Tipo de tarea"] = frame["Tipo de tarea"].map({
            "analyze": "Análisis de capturas", "evaluate-flow": "Evaluación de anomalías TCP",
            "evaluate": "Evaluación de datos sintéticos", "record-session": "Prueba de tráfico MQTT local",
            "convert-pcap": "Conversión de captura PCAP",
            "wifi-snapshot": "Obtener estado Wi-Fi",
            "wifi-survey": "Listar redes Wi-Fi visibles",
            "lan-scan": "Reconocimiento autorizado de red local",
            "devices": "Inventario de clientes/dispositivos MQTT",
            "setup-broker": "Preparar brokers MQTT locales",
            "capture": "Captura de tráfico MQTT PCAPNG",
        }).fillna(frame["Tipo de tarea"])
    if "Estado" in frame:
        frame["Estado"] = frame["Estado"].map({
            "starting": "Preparando", "running": "En ejecución", "completed": "Completado",
            "failed": "Error", "interrupted": "Interrumpido",
        }).fillna(frame["Estado"])
    return frame


COLUMN_TRANSLATIONS = {
    # Inventario / capturas
    "capture": "Captura", "capture_id": "Identificador de captura", "port": "Puerto",
    "profile": "Perfil de seguridad", "security_profile": "Perfil de seguridad",
    "clients": "Clientes observados", "tcp_streams": "Flujos TCP", "tcp_packets": "Paquetes TCP",
    "mqtt_connects_clear": "Conexiones MQTT en claro",
    "connect_with_credentials": "Conexiones con credenciales",
    # Paquetes
    "frame_number": "N.º de paquete", "timestamp_utc": "Fecha y hora (UTC)",
    "relative_time_s": "Tiempo desde el inicio (s)", "source_ip": "IP de origen",
    "source_port": "Puerto de origen", "destination_ip": "IP de destino",
    "destination_port": "Puerto de destino", "tcp_stream": "Flujo TCP",
    "frame_bytes": "Tamaño del paquete (bytes)", "tcp_payload_bytes": "Datos TCP (bytes)",
    "mqtt_message_type": "Tipo de mensaje MQTT", "mqtt_type_code": "Código de mensaje MQTT",
    "mqtt_topic": "Tema MQTT", "mqtt_qos": "Nivel QoS", "mqtt_message_id": "Identificador de mensaje",
    "mqtt_remaining_length": "Longitud restante MQTT",
    "tls_record_content_type": "Tipo de registro TLS", "tls_handshake_type": "Tipo de negociación TLS",
    "tls_record_count": "Cantidad de registros TLS",
    "tls_application_data_record_count": "Registros TLS de datos de aplicación",
    "tls_application_data_record_bytes": "Datos de aplicación TLS (bytes)",
    "tls_record_version": "Versión del registro TLS", "tls_parse_source": "Fuente de interpretación TLS",
    # Ventanas y características de flujos
    "application_visibility": "Visibilidad de la aplicación", "capture_file": "Archivo de captura",
    "window_index": "Número de ventana", "window_start_utc": "Inicio de ventana (UTC)",
    "window_seconds": "Duración de ventana (s)", "endpoint_a": "Extremo A", "endpoint_b": "Extremo B",
    "broker_port": "Puerto del broker", "is_tls_listener_port": "Es puerto TLS",
    "tcp_packet_count": "Cantidad de paquetes TCP", "frame_bytes_sum": "Bytes totales",
    "tcp_payload_bytes_sum": "Datos TCP totales (bytes)",
    "avg_tcp_payload_bytes": "Promedio de datos TCP (bytes)",
    "mqtt_decoded_packet_count": "Paquetes MQTT interpretados",
    "mqtt_connect_count": "Mensajes CONNECT", "mqtt_connack_count": "Mensajes CONNACK",
    "mqtt_publish_count": "Publicaciones PUBLISH", "mqtt_puback_count": "Confirmaciones PUBACK",
    "mqtt_subscribe_count": "Suscripciones", "mqtt_suback_count": "Confirmaciones de suscripción",
    "mqtt_unsubscribe_count": "Cancelaciones de suscripción",
    "mqtt_disconnect_count": "Desconexiones MQTT", "mqtt_other_count": "Otros mensajes MQTT",
    "connack_count": "Respuestas de conexión", "disconnect_count": "Desconexiones",
    "connection_count": "Conexiones", "connection_rate_per_minute": "Conexiones por minuto",
    "connections_per_minute": "Conexiones por minuto", "capture_duration_s": "Duración de captura (s)",
    "capture_duration_seconds": "Duración de captura (s)", "count": "Cantidad",
    "count_requested": "Cantidad solicitada", "interface": "Interfaz de red",
    "interval": "Intervalo", "interval_seconds": "Intervalo (s)", "host": "Equipo de destino",
    "kind": "Tipo", "plan_id": "Identificador del plan", "pcap_path": "Ruta de la captura",
    "packets_csv": "Archivo CSV de paquetes", "windows_csv": "Archivo CSV de ventanas",
    "manifest_json": "Archivo de manifiesto", "session_json": "Archivo de sesión",
    "publisher": "Publicador MQTT", "publish_count": "Publicaciones", "puback_count": "Confirmaciones PUBACK",
    "tls_enabled": "TLS habilitado", "certificate_verification": "Verificación del certificado",
    "username_used": "Se usó usuario", "username_flag": "Indicador de usuario",
    "credential_prompted_before_capture": "Credenciales solicitadas antes de capturar",
    "observation_unit": "Unidad de observación", "session_class": "Clase de sesión",
    "scenario_id": "Identificador de escenario", "scenario_type": "Tipo de escenario",
    "label_note": "Nota de la etiqueta", "label_scope": "Alcance de la etiqueta",
    "source_label_scope": "Origen y alcance de la etiqueta", "validation_status": "Estado de validación",
    "finished_at_utc": "Finalización (UTC)", "started_at_utc": "Inicio (UTC)",
    "packet_rows": "Filas de paquetes", "mqtt_decoded_packet_rows": "Paquetes MQTT interpretados",
    "window_count": "Cantidad de ventanas", "windows_csv": "Archivo CSV de ventanas",
    "experiment_windows_csv": "CSV de ventanas experimentales", "rule_version": "Versión de reglas",
    "rule_high_frequency": "Regla de frecuencia alta", "rule_short_connections": "Regla de conexiones cortas",
    "benign_max_connection_rate_per_minute": "Máximo benigno de conexiones/min",
    "benign_max_rate_per_minute": "Máximo benigno de publicaciones/min",
    "max_publish_count_5s": "Máximo de publicaciones (5 s)",
    "max_publish_rate_per_minute_5s": "Máxima tasa de publicación (5 s)",
    "mean_connection_duration_seconds": "Duración media de conexión (s)",
    "mean_connection_interval_seconds": "Intervalo medio entre conexiones (s)",
    "mean_flow_observed_duration_s": "Duración observada del flujo (s)",
    "mean_intra_stream_publish_interval_ms": "Intervalo entre publicaciones (ms)",
    "mean_mqtt_remaining_length": "Longitud media restante MQTT",
    "unique_topics": "Temas distintos", "tls_enabled": "TLS habilitado",
    "description": "Descripción", "evidence": "Evidencia", "explanation": "Explicación",
    "recommendation": "Recomendación", "finding_id": "Identificador del hallazgo",
    "severity": "Severidad", "title": "Título", "status": "Estado",
    "cwe": "CWE", "rule_alert": "Alerta por reglas", "iforest_alert": "Alerta del bosque de aislamiento",
    "hybrid_alert": "Alerta del sistema combinado", "rule_reasons": "Motivos de reglas",
    "hybrid_reasons": "Motivos de la alerta", "hybrid_severity": "Severidad del sistema combinado",
    "rule_severity": "Severidad por reglas", "result": "Resultado",
    "mqtt_qos0_publish_count": "Publicaciones QoS 0",
    "mqtt_qos1_publish_count": "Publicaciones QoS 1",
    "mqtt_qos2_publish_count": "Publicaciones QoS 2",
    "mqtt_unique_topics_count": "Temas MQTT distintos",
    "avg_mqtt_remaining_length": "Tamaño medio del mensaje MQTT (bytes)",
    "publish_rate_per_minute": "Publicaciones por minuto",
    "puback_publish_ratio": "Relación de confirmaciones/publicaciones",
    "tls_record_packet_count": "Paquetes con registros TLS",
    "tls_handshake_packet_count": "Paquetes de negociación TLS", "tls_observed": "TLS observado",
    "label_suspicious": "Etiqueta conocida: sospechoso", "label_status": "Estado de la etiqueta",
    "behavior_label": "Etiqueta de comportamiento", "behavior_label_status": "Origen de la etiqueta",
    # Evaluaciones sintéticas / bosque
    "event_id": "Identificador de evento", "timestamp": "Fecha y hora",
    "session_id": "Sesión", "device_id": "Dispositivo", "scenario": "Escenario",
    "split": "Partición", "mqtt_tls": "MQTT usa TLS", "auth_failures_5m": "Fallos de autenticación (5 min)",
    "reconnects_5m": "Reconexiones (5 min)", "publish_rate_min": "Publicaciones por minuto",
    "avg_payload_bytes": "Tamaño medio de carga (bytes)", "unique_topics_5m": "Temas distintos (5 min)",
    "retained_ratio": "Proporción de mensajes retenidos", "client_id_changed": "Cambió el identificador de cliente",
    "wifi_reconnects_5m": "Reconexiones Wi-Fi (5 min)", "anomaly_score": "Puntuación de anomalía",
    "rule_alert": "Alerta por reglas", "rule_severity": "Severidad por reglas",
    "rule_reasons": "Motivos de reglas", "iforest_alert": "Alerta del bosque de aislamiento",
    "hybrid_alert": "Alerta del sistema combinado", "hybrid_reasons": "Motivos de la alerta",
    "hybrid_severity": "Severidad del sistema combinado", "detector": "Detector",
    "precision_pct": "Precisión (%)", "recall_pct": "Sensibilidad (%)",
    "f1_pct": "Puntuación F1 (%)", "accuracy_pct": "Exactitud (%)",
    "fpr_pct": "Tasa de falsas alarmas (%)", "tn": "Legítimos reconocidos (TN)",
    "fp": "Falsas alarmas (FP)", "fn": "Anomalías no detectadas (FN)",
    "tp": "Anomalías detectadas (TP)",
    # Flujos del bosque de aislamiento
    "stream": "Flujo TCP", "n_pkts": "Cantidad de paquetes", "duration_s": "Duración (s)",
    "mean_iat_s": "Intervalo medio entre paquetes (s)", "pkts_per_s": "Paquetes por segundo",
    "label": "Etiqueta real", "anomaly_score": "Puntuación de anomalía",
    "flow_alert": "Marcado como anómalo",
    # Inventario de dispositivos
    "device_key": "Clave del dispositivo", "client_id": "Identificador MQTT del cliente",
    "mqtt_version": "Versión MQTT", "keepalive_s": "Intervalo de mantenimiento (s)",
    "clean_session": "Sesión limpia", "username_flag": "Indicador de usuario",
    "tls_ja3": "Huella TLS JA3", "connections": "Conexiones", "publishes": "Publicaciones",
    "publish_rate_per_min": "Publicaciones por minuto",
    "mean_publish_interval_ms": "Intervalo medio entre publicaciones (ms)",
    "mean_payload_bytes": "Tamaño medio de mensaje (bytes)", "topics": "Temas observados",
    "device_type_guess": "Tipo de dispositivo estimado", "type_basis": "Base de la estimación",
}

VALUE_TRANSLATIONS = {
    "normal": "Tráfico normal", "legitimate_irregular": "Variación legítima",
    "insecure_mqtt": "MQTT sin protección", "auth_anomaly": "Anomalía de autenticación",
    "behavior_anomaly": "Anomalía de comportamiento",
    "Solo Isolation Forest": "Solo bosque de aislamiento",
    "Solo reglas": "Solo reglas", "Sistema híbrido": "Sistema combinado",
    "BENIGN_TELEMETRY": "Telemetría benigna de laboratorio",
    "known_benign_generated_session": "Sesión benigna generada y conocida",
    "unknown": "Desconocido", "UNKNOWN": "Desconocido",
    "OPEN": "OPEN · sin cifrado ni autenticación",
    "AUTH": "AUTH · autenticación sin TLS",
    "TLS": "TLS · conexión cifrada",
    "A1": "Escenario A1", "A2": "Escenario A2", "BENIGN": "Tráfico benigno",
    "benign": "Tráfico benigno", "anomalous": "Tráfico anómalo",
    "normal": "Tráfico normal", "NORMAL": "Tráfico normal",
    "CRITICA": "Crítica", "CRITICAL": "Crítica", "HIGH": "Alta",
    "ALTA": "Alta", "MEDIUM": "Media", "MEDIA": "Media", "LOW": "Baja",
    "BAJA": "Baja", "INFO": "Informativa", "critical": "Crítica",
    "high": "Alta", "medium": "Media", "low": "Baja", "info": "Informativa",
    "done": "Completado", "running": "En ejecución", "failed": "Error",
    "loso_benign": "Validación: sesión legítima excluida", "holdout": "Prueba separada",
    "train": "Entrenamiento", "test": "Prueba", "dev": "Desarrollo",
    "Etiqueta real: legítimo": "Etiqueta real: tráfico legítimo",
    "Etiqueta real: anómalo": "Etiqueta real: tráfico anómalo",
    "Predicción: legítimo": "Predicción: tráfico legítimo",
    "Predicción: anómalo": "Predicción: tráfico anómalo",
    "pending": "Pendiente", "true": "Sí", "false": "No",
    "True": "Sí", "False": "No", "unknown": "Desconocido",
}


def localize_frame(frame: pd.DataFrame) -> pd.DataFrame:
    """Traduce encabezados, categorías e índices solo para presentación; no altera archivos originales."""
    if frame is None:
        return pd.DataFrame()
    out = frame.copy()

    def translate_cell(value: Any) -> Any:
        if isinstance(value, (list, tuple, set)):
            return ", ".join(str(item) for item in value)
        if isinstance(value, dict):
            return json.dumps(value, ensure_ascii=False)
        if isinstance(value, bool):
            return "Sí" if value else "No"
        try:
            return VALUE_TRANSLATIONS.get(value, value)
        except (TypeError, ValueError):
            return value

    out.rename(columns=COLUMN_TRANSLATIONS, inplace=True)
    for column in out.columns:
        if pd.api.types.is_object_dtype(out[column]) or pd.api.types.is_string_dtype(out[column]) or pd.api.types.is_bool_dtype(out[column]):
            out[column] = out[column].map(translate_cell)
    if out.index.dtype == object or pd.api.types.is_string_dtype(out.index.dtype):
        out.index = pd.Index([translate_cell(item) for item in out.index], name=out.index.name)
    if out.index.name:
        out.index.name = COLUMN_TRANSLATIONS.get(str(out.index.name), str(out.index.name))
    out.columns.name = COLUMN_TRANSLATIONS.get(str(out.columns.name), out.columns.name) if out.columns.name else None
    return out


def read_findings(output_dir: Path) -> pd.DataFrame:
    path = output_dir / "agent_findings.csv"
    if not path.exists():
        return pd.DataFrame()
    try:
        return pd.read_csv(path, encoding="utf-8-sig").fillna("")
    except Exception:
        return pd.DataFrame()


def read_inventory(output_dir: Path) -> list[dict[str, Any]]:
    data = read_json(output_dir / "agent_inventory.json", [])
    return data if isinstance(data, list) else []


def render_execution_summary(metrics: dict[str, Any], title: str = "Resumen cuantitativo de la ejecución") -> None:
    """Presenta contadores de origen, captura y detección sin mezclarlos."""
    st.markdown(f"### {title}")
    value = lambda key: metrics.get(key) if metrics.get(key) is not None else "—"
    first = st.columns(3)
    first[0].metric("Mensajes solicitados", value("messages_requested"))
    first[1].metric("Publicados y confirmados (QoS 1)", value("messages_confirmed"))
    first[2].metric("Paquetes capturados", value("packets_captured"))
    second = st.columns(3)
    second[0].metric("Flujos TCP analizados", value("tcp_flows"))
    second[1].metric("Hallazgos únicos", value("unique_findings"))
    second[2].metric("Hallazgos con evidencia de captura", value("capture_findings_with_evidence"))
    if metrics.get("capture_findings") is not None or metrics.get("global_findings") is not None:
        capture_findings = metrics.get("capture_findings") if metrics.get("capture_findings") is not None else 0
        global_findings = metrics.get("global_findings") if metrics.get("global_findings") is not None else 0
        st.caption(f"Alcance: {capture_findings} hallazgo(s) asociados a esta captura · {global_findings} aviso(s) global(es). Los avisos globales no se atribuyen a un paquete concreto.")
    if metrics.get("tls_enabled"):
        tls_records = metrics.get("tls_application_data_records")
        tls_detail = f" Se observaron {tls_records} registros TLS de datos de aplicación." if tls_records is not None else ""
        st.info("La sesión utilizó TLS. Los paquetes y flujos TCP se contabilizan, pero los mensajes MQTT PUBLISH/PUBACK viajan dentro del canal cifrado y pueden no ser interpretables por TShark sin descifrar TLS." + tls_detail)
    elif metrics.get("publish_messages_observed") is not None:
        st.caption(f"Mensajes MQTT interpretados en la captura: {metrics['publish_messages_observed']} PUBLISH y {metrics['puback_messages_observed'] if metrics.get('puback_messages_observed') is not None else '—'} PUBACK. Los hallazgos representan condiciones de seguridad distintas, no el número de paquetes.")
    if metrics.get("packets_client_to_broker") is not None or metrics.get("packets_broker_to_client") is not None:
        to_broker = metrics.get("packets_client_to_broker") if metrics.get("packets_client_to_broker") is not None else "—"
        from_broker = metrics.get("packets_broker_to_client") if metrics.get("packets_broker_to_client") is not None else "—"
        st.caption(f"Dirección de paquetes TCP: {to_broker} cliente → broker · {from_broker} broker → cliente. Incluye ACK y otros segmentos TCP, no solo mensajes MQTT.")


def list_analysis_runs() -> list[tuple[Path, dict[str, Any]]]:
    """Devuelve análisis terminados conservando cada ejecución para compararla."""
    history = read_json(HISTORY_FILE, []) or []
    rows: list[tuple[Path, dict[str, Any]]] = []
    seen: set[str] = set()
    if isinstance(history, list):
        for item in history:
            if item.get("mode") not in {"analyze", "quick-test", "lan-test"} or item.get("status") != "completed":
                continue
            candidate = as_path(item.get("output_dir", ""))
            if item.get("mode") in {"quick-test", "lan-test"}:
                candidate = candidate / "analisis"  # estas pruebas guardan su análisis en esta subcarpeta
            key = str(candidate.resolve())
            if key in seen or not (candidate / "agent_findings.csv").is_file():
                continue
            seen.add(key)
            rows.append((candidate, item))
    return rows


def latest_analysis_dir() -> Path:
    runs = list_analysis_runs()
    return runs[0][0] if runs else ROOT / "results" / "agent"


def latest_flow_metrics() -> Path | None:
    history = read_json(HISTORY_FILE, []) or []
    if isinstance(history, list):
        for row in history:
            if row.get("mode") == "evaluate-flow" and row.get("status") == "completed":
                candidate = as_path(row.get("output_dir", "")) / "flow_anomaly_local_metrics.json"
                if candidate.exists():
                    return candidate
    fallback = ROOT / "results" / "flow_anomaly_local" / "flow_anomaly_local_metrics.json"
    return fallback if fallback.exists() else None


def load_job() -> dict[str, Any]:
    state = read_json(JOB_STATE, {}) or {}
    if not isinstance(state, dict):
        return {}
    if state.get("status") in {"starting", "running"}:
        pid = state.get("pid")
        if pid:
            alive = False
            try:
                import psutil
                alive = psutil.pid_exists(int(pid)) and psutil.Process(int(pid)).is_running()
            except Exception:
                try:
                    os.kill(int(pid), 0)
                    alive = True
                except (OSError, ValueError, TypeError):
                    alive = False
            if not alive:
                state.update({"status": "interrupted", "finished_at": now_iso(), "return_code": None})
                write_json(JOB_STATE, state)
    return state


def job_is_running() -> bool:
    return load_job().get("status") in {"starting", "running"}


def launch_job(mode: str, cli_args: list[str], label: str, output_dir: Path | None = None,
               source_file: Path | None = None, extra_env: dict[str, str] | None = None,
               task_details: dict[str, Any] | None = None) -> str:
    RUNTIME.mkdir(parents=True, exist_ok=True)
    with _PROCESS_GUARD:
        try:
            fd = os.open(LAUNCH_LOCK, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except FileExistsError:
            try:
                age = datetime.now().timestamp() - LAUNCH_LOCK.stat().st_mtime
                if age > 30:
                    LAUNCH_LOCK.unlink(missing_ok=True)
                    fd = os.open(LAUNCH_LOCK, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                else:
                    raise RuntimeError("Se está preparando otra ejecución local. Inténtalo de nuevo en unos segundos.")
            except FileNotFoundError:
                fd = os.open(LAUNCH_LOCK, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        os.close(fd)
        try:
            current = load_job()
            if current.get("status") in {"starting", "running"}:
                raise RuntimeError("Ya hay un proceso activo. Espera a que termine antes de iniciar otro.")
            job_id = f"{now_stamp()}_{uuid.uuid4().hex[:6]}"
            LOG_DIR.mkdir(parents=True, exist_ok=True)
            log_path = LOG_DIR / f"{job_id}.log"
            runtime_output = str(output_dir) if output_dir else ""
            state = {
                "job_id": job_id,
                "mode": mode,
                "label": label,
                "status": "starting",
                "pid": None,
                "started_at": now_iso(),
                "finished_at": None,
                "return_code": None,
                "log_file": str(log_path),
                "output_dir": runtime_output,
                "source_file": str(source_file) if source_file else None,
            }
            if task_details:
                state.update(task_details)
            write_json(JOB_STATE, state)
            if output_dir:
                output_dir.mkdir(parents=True, exist_ok=True)
            command = [
                sys.executable, "-u", "-m", "wifi_mqtt_agent.web_runner",
                "--mode", mode,
                "--job-state", str(JOB_STATE),
                "--job-id", job_id,
                "--history-file", str(HISTORY_FILE),
            ]
            if mode == "evaluate-flow" and output_dir:
                command += ["--artifact-dir", str(output_dir)]
            command += ["--", *cli_args]
            env = os.environ.copy()
            src = str(ROOT / "src")
            env["PYTHONPATH"] = src + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
            env["PYTHONUNBUFFERED"] = "1"
            env["PYTHONIOENCODING"] = "utf-8"  # la consola lee el registro como UTF-8
            if extra_env:
                env.update({str(key): str(value) for key, value in extra_env.items()})
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
            with log_path.open("w", encoding="utf-8", errors="replace") as log_handle:
                process = subprocess.Popen(
                    command,
                    cwd=ROOT,
                    env=env,
                    stdin=subprocess.DEVNULL,
                    stdout=log_handle,
                    stderr=subprocess.STDOUT,
                    shell=False,
                    creationflags=creationflags,
                    close_fds=True,
                )
            refreshed = read_json(JOB_STATE, {}) or {}
            if refreshed.get("job_id") == job_id and refreshed.get("status") == "starting":
                refreshed.update({"status": "running", "pid": process.pid})
                write_json(JOB_STATE, refreshed)
            return job_id
        finally:
            LAUNCH_LOCK.unlink(missing_ok=True)


def find_mosquitto() -> str | None:
    """Localiza Mosquitto en PATH o en rutas habituales de Windows."""
    found = shutil.which("mosquitto")
    if found:
        return found
    candidates = [
        Path(r"C:\Program Files\mosquitto\mosquitto.exe"),
        Path(r"C:\Program Files\Mosquitto\mosquitto.exe"),
        Path(r"C:\Program Files (x86)\mosquitto\mosquitto.exe"),
    ]
    return str(next((candidate for candidate in candidates if candidate.is_file()), "")) or None


def find_npcap() -> bool:
    """Comprueba si el controlador Npcap está instalado en Windows."""
    if os.name != "nt":
        return False
    if Path(r"C:\Windows\System32\drivers\npcap.sys").is_file():
        return True
    try:
        result = subprocess.run(
            ["sc.exe", "query", "npcap"], capture_output=True, text=True,
            timeout=5, shell=False,
        )
        return result.returncode == 0 and "SERVICE_NAME" in result.stdout
    except (OSError, subprocess.SubprocessError):
        return False


def port_listener_info(port: int) -> dict[str, Any] | None:
    """Devuelve propietario, ejecutable y servicio Windows del puerto, si se puede."""
    try:
        import psutil
        for connection in psutil.net_connections(kind="inet"):
            if connection.status != psutil.CONN_LISTEN or not connection.laddr:
                continue
            if int(connection.laddr.port) != int(port):
                continue
            pid = connection.pid
            info: dict[str, Any] = {"pid": pid, "name": "proceso desconocido", "exe": None}
            if pid:
                try:
                    process = psutil.Process(pid)
                    info["name"] = process.name()
                    try:
                        info["exe"] = process.exe()
                    except (psutil.Error, OSError):
                        pass
                except (psutil.Error, OSError):
                    pass
                if os.name == "nt":
                    try:
                        for service in psutil.win_service_iter():
                            try:
                                service_info = service.as_dict()
                            except (psutil.Error, OSError):
                                continue
                            if int(service_info.get("pid") or 0) == int(pid):
                                info["service_name"] = service_info.get("name")
                                info["service_display_name"] = service_info.get("display_name")
                                info["service_status"] = service_info.get("status")
                                info["service_binpath"] = service_info.get("binary_path") or service_info.get("binpath")
                                break
                    except (AttributeError, psutil.Error, OSError):
                        pass
            return info
    except Exception:
        pass
    return None


def port_is_bindable(port: int) -> bool:
    """Comprueba si el puerto puede reservarse en loopback, sin abrirlo a la LAN."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", int(port)))
        return True
    except OSError:
        return False


def broker_config_for_port(port: int) -> Path:
    """Genera una configuración temporal y portable para Mosquitto.

    Conserva las configuraciones originales como plantillas, pero reconstruye las
    rutas de ACL, contraseñas y certificados con la ubicación actual del proyecto.
    Mosquitto recibe las rutas sin comillas: su parser toma el resto de la línea
    como valor literal, incluidas las comillas si se escriben. Los espacios de la
    ruta se conservan sin delimitadores.
    """
    profiles = {
        1883: ("open", "mosquitto-local-insecure.conf"),
        1884: ("auth", "mosquitto-local-auth.conf"),
        8883: ("tls", "mosquitto-local-tls.conf"),
    }
    if int(port) not in profiles:
        raise ValueError("Puerto de laboratorio no reconocido. El núcleo usa 1883, 1884 y 8883.")
    profile, filename = profiles[int(port)]
    template = ROOT / "broker" / filename
    if not template.is_file():
        # Permite que Preparar el laboratorio muestre el estado de preparación sin romper la interfaz.
        # El inicio del broker validará que exista la plantilla.
        return template
    migrate_default_lab_acl(ROOT / "broker" / "acl.conf")
    text = template.read_text(encoding="utf-8", errors="replace")
    text = re.sub(r"(?im)^\s*listener\s+\d+\s+[^\r\n]+", f"listener {int(port)} 127.0.0.1", text, count=1)

    replacements = {
        "password_file": (ROOT / "broker" / "passwords.txt").as_posix(),
        "acl_file": (ROOT / "broker" / "acl.conf").as_posix(),
        "cafile": (ROOT / "certs" / "ca.crt").as_posix(),
        "certfile": (ROOT / "certs" / "server.crt").as_posix(),
        "keyfile": (ROOT / "certs" / "server.key").as_posix(),
    }
    for directive, value in replacements.items():
        if directive in {"cafile", "certfile", "keyfile"} and profile != "tls":
            continue
        if directive in {"password_file", "acl_file"} and profile == "open":
            continue
        # Mosquitto conserva literalmente las comillas en conf__parse_string();
        # el parser ya consume el resto completo de la línea, incluidos espacios.
        new_line = f'{directive} {value}'
        pattern = rf"(?im)^\s*{directive}\s+.*$"
        if re.search(pattern, text):
            text = re.sub(pattern, new_line, text, count=1)
        else:
            text = text.rstrip() + "\n" + new_line + "\n"

    runtime_dir = RUNTIME / "broker-configs"
    runtime_dir.mkdir(parents=True, exist_ok=True)
    output = runtime_dir / f"mosquitto-local-{profile}.conf"
    output.write_text(text.rstrip() + "\n", encoding="utf-8")
    return output


def owned_broker_process(state: dict[str, Any] | None = None):
    """Devuelve el proceso Mosquitto solo si coincide PID, fecha de creación y configuración guardados."""
    state = state if state is not None else (read_json(BROKER_STATE, {}) or {})
    pid = state.get("pid")
    if not pid:
        return None
    try:
        import psutil
        process = psutil.Process(int(pid))
        expected_created = float(state.get("process_created_at", 0))
        if expected_created and abs(process.create_time() - expected_created) > 2.0:
            return None
        name = process.name().lower()
        command = " ".join(process.cmdline()).lower().replace("/", "\\")
        expected_config = str(as_path(state.get("config", ""))).lower().replace("/", "\\")
        if "mosquitto" not in name or expected_config not in command:
            return None
        return process
    except Exception:
        return None


def broker_status(port: int | None = None) -> tuple[bool, str]:
    state = read_json(BROKER_STATE, {}) or {}
    check_port = int(port or state.get("port", 1883))
    is_owned = int(state.get("port", -1)) == check_port and owned_broker_process(state)
    if is_owned and local_broker_available(check_port):
        return True, "Iniciado desde la interfaz"
    if not port_is_bindable(check_port):
        owner = port_listener_info(check_port) or {}
        name = str(owner.get("name", "otro proceso"))
        pid = owner.get("pid")
        suffix = f" (PID {pid})" if pid else ""
        return False, f"Puerto ocupado por {name}{suffix}; no se reutilizará automáticamente"
    return False, "Puerto libre en 127.0.0.1"


def start_local_broker(port: int, lan: bool = False) -> dict[str, Any]:
    """Inicia Mosquitto en loopback. Con lan=True escucha también en la red de la casa,
    solo para la prueba con un dispositivo externo, sin contraseña y en el puerto 1883."""
    executable = find_mosquitto()
    if not executable:
        raise RuntimeError("No se encontró mosquitto.exe. Instala Eclipse Mosquitto y vuelve a intentarlo.")
    if lan:
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        config = LOG_DIR / "mosquitto-lan.conf"
        config.write_text("listener 1883 0.0.0.0\nallow_anonymous true\npersistence false\n", encoding="utf-8")
    else:
        config = broker_config_for_port(port)
    if not config.is_file():
        raise RuntimeError("No existen las configuraciones del laboratorio. En Preparar el laboratorio ejecuta primero `python -m wifi_mqtt_agent setup-broker`.")
    if port in {1884, 8883} and not (ROOT / "broker" / "passwords.txt").is_file():
        raise RuntimeError("Este perfil requiere broker/passwords.txt. Sigue el paso de creación de usuario iot_lab en Preparar el laboratorio.")
    state = read_json(BROKER_STATE, {}) or {}
    same_kind = str(state.get("config", "")).endswith("mosquitto-lan.conf") == lan
    if not same_kind and owned_broker_process(state) is not None:
        stop_local_broker()
        state = read_json(BROKER_STATE, {}) or {}
    if int(state.get("port", -1)) == int(port) and owned_broker_process(state) and local_broker_available(port):
        return {"started": False, "message": f"El broker del laboratorio ya escucha en 127.0.0.1:{port}."}
    if not port_is_bindable(port):
        owner = port_listener_info(port) or {}
        raise RuntimeError(
            f"El puerto {port} ya está ocupado por {owner.get('name', 'otro proceso')} "
            f"(PID {owner.get('pid', 'no identificado')}). Si es mosquitto.exe, abre Preparar el laboratorio "
            "y utiliza «Liberar puerto» con confirmación de Windows. Si es otro programa, no se finalizará automáticamente."
        )
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    log_path = LOG_DIR / f"mosquitto-{port}.log"
    if lan:
        # Registro propio y vacío en cada apertura, para ver solo esta prueba.
        log_path = LOG_DIR / "mosquitto-lan.log"
        log_path.write_text("", encoding="utf-8")
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
    with log_path.open("a", encoding="utf-8", errors="replace") as log_handle:
        process = subprocess.Popen(
            [executable, "-c", str(config), "-v"], cwd=ROOT,
            stdin=subprocess.DEVNULL, stdout=log_handle, stderr=subprocess.STDOUT,
            shell=False, creationflags=creationflags, close_fds=True,
        )
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline and process.poll() is None and not local_broker_available(port):
        time.sleep(0.2)
    if process.poll() is not None or not local_broker_available(port):
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
        raise RuntimeError(f"Mosquitto no quedó escuchando en 127.0.0.1:{port}. Revisa el registro: {log_path}\n{tail_log(log_path, 60)}")
    try:
        import psutil
        created = psutil.Process(process.pid).create_time()
    except Exception:
        created = time.time()
    state = {
        "pid": process.pid, "process_created_at": created, "port": int(port),
        "config": str(config), "log_file": str(log_path), "started_at": now_iso(),
        "owned_by_app": True,
    }
    write_json(BROKER_STATE, state)
    return {"started": True, "message": f"Broker iniciado en 127.0.0.1:{port}.", "log_file": str(log_path)}


def stop_local_broker() -> str:
    state = read_json(BROKER_STATE, {}) or {}
    process = owned_broker_process(state)
    if process is None:
        if state:
            state["owned_by_app"] = False
            write_json(BROKER_STATE, state)
        raise RuntimeError("No hay un broker iniciado por esta interfaz que pueda detener con seguridad. Si lo abriste manualmente, ciérralo desde su propia terminal.")
    try:
        process.terminate()
        process.wait(timeout=5)
    except Exception:
        try:
            process.kill()
        except Exception:
            pass
    state.update({"owned_by_app": False, "stopped_at": now_iso()})
    write_json(BROKER_STATE, state)
    return f"Broker local del puerto {state.get('port')} detenido."


def render_mosquitto_release_control(port: int, owner: dict[str, Any] | None, key_prefix: str) -> None:
    """Ofrece detener únicamente el proceso Mosquitto verificado que ocupa el puerto."""
    if not owner or not is_mosquitto_executable(owner.get("name"), owner.get("exe")):
        return
    pid = owner.get("pid")
    if not pid or not owner.get("exe"):
        st.warning("Windows identifica Mosquitto, pero no pudo obtener PID y ruta del ejecutable. No se ofrecerá finalizarlo a ciegas.")
        return

    current_state = read_json(BROKER_STATE, {}) or {}
    owned_process = owned_broker_process(current_state)
    if owned_process is not None and int(owned_process.pid) == int(pid):
        st.caption(f"El puerto {port} pertenece al broker iniciado por esta interfaz. Usa «Detener broker iniciado aquí».")
        return

    service_name = owner.get("service_name")
    if service_name:
        st.caption(
            f"Servicio detectado: {owner.get('service_display_name') or service_name} · "
            f"estado: {owner.get('service_status') or 'desconocido'}."
        )
    else:
        st.caption("Mosquitto parece ejecutarse como proceso independiente, no como servicio de Windows.")

    with st.expander(f"Liberar puerto {port} (requiere confirmación de Windows)", expanded=False):
        st.warning(
            f"Se solicitará detener exclusivamente mosquitto.exe (PID {pid}) que ahora escucha en el puerto {port}. "
            "Si es un broker que utiliza otro programa, sus conexiones MQTT se interrumpirán. "
            "No se tocarán otros procesos ni se abrirá el puerto a la red."
        )
        confirmed = st.checkbox(
            f"Confirmo detener mosquitto.exe (PID {pid}) para liberar el puerto {port}.",
            value=False,
            key=f"{key_prefix}_confirm_stop_{port}_{pid}",
        )
        if st.button(
            f"Solicitar permiso y liberar {port}",
            key=f"{key_prefix}_stop_mosquitto_{port}_{pid}",
            disabled=not confirmed or job_is_running(),
            use_container_width=True,
        ):
            try:
                current_state = read_json(BROKER_STATE, {}) or {}
                owned_process = owned_broker_process(current_state)
                if owned_process is not None and int(owned_process.pid) == int(pid):
                    message = stop_local_broker()
                    st.success(message)
                    st.info("El broker iniciado por la interfaz se detuvo. Actualiza el estado del puerto para comprobarlo.")
                else:
                    message = request_stop_mosquitto_listener(
                        port=int(port), expected_pid=int(pid), expected_exe=str(owner["exe"]), project_root=ROOT
                    )
                    st.success(message)
                    st.info(
                        "Acepta el aviso de Control de cuentas de usuario de Windows. "
                        "Cuando termine, pulsa «Actualizar estado del puerto» para comprobar que quedó libre."
                    )
            except Exception as exc:
                st.error(f"No se pudo solicitar la liberación: {exc}")
        if st.button("Actualizar estado del puerto", key=f"{key_prefix}_refresh_port_{port}", use_container_width=True):
            st.rerun()


def maybe_stop_broker_after_job(state: dict[str, Any]) -> dict[str, Any]:
    if (state.get("mode") in {"record-session", "quick-test"} and state.get("status") in {"completed", "failed", "interrupted"}
            and state.get("auto_stop_broker") and state.get("broker_started_for_job")
            and not state.get("broker_stopped_after_job")):
        broker = read_json(BROKER_STATE, {}) or {}
        process = owned_broker_process(broker)
        if process is not None:
            try:
                process.terminate()
                process.wait(timeout=5)
            except Exception:
                try:
                    process.kill()
                except Exception:
                    pass
        broker.update({"owned_by_app": False, "stopped_at": now_iso()})
        write_json(BROKER_STATE, broker)
        state["broker_stopped_after_job"] = True
        write_json(JOB_STATE, state)
    return state


def tail_log(path: str | Path, max_lines: int = 180) -> str:
    try:
        lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
        return "\n".join(lines[-max_lines:]) if lines else "(El proceso todavía no ha escrito salida.)"
    except OSError:
        return "No se pudo abrir el archivo de registro."


# ---------------------------------------------------------------------------
# Archivos generados por una tarea: verlos, abrirlos o descargarlos.
# ---------------------------------------------------------------------------
PREVIEW_TYPES = {".md", ".csv", ".json", ".txt", ".log", ".png", ".jsonl"}


def open_in_system(path: Path) -> None:
    """Abre un archivo o carpeta con el programa predeterminado de Windows."""
    if hasattr(os, "startfile"):
        os.startfile(str(path))  # type: ignore[attr-defined]
    else:
        st.info(f"Abrir directamente solo funciona en Windows. Ruta: {path}")


def files_created_by_job(state: dict[str, Any]) -> list[Path]:
    """Archivos de la carpeta de la tarea que se modificaron desde que empezó."""
    try:
        since = datetime.fromisoformat(str(state.get("started_at"))).timestamp() - 2
    except Exception:
        since = 0
    candidates: list[Path] = []
    if state.get("capture_output"):
        candidates.append(as_path(state["capture_output"]))
    if state.get("output_dir"):
        folder = as_path(state["output_dir"])
        if folder.is_dir():
            candidates += [p for p in folder.rglob("*") if p.is_file()]
    unique = {p.resolve(): p for p in candidates if p.is_file() and p.stat().st_mtime >= since}
    return sorted(unique.values(), key=lambda p: p.stat().st_mtime, reverse=True)[:40]


def preview_file(path: Path) -> None:
    suffix = path.suffix.lower()
    try:
        if suffix == ".png":
            st.image(str(path), use_container_width=True)
        elif suffix == ".md":
            st.markdown(path.read_text(encoding="utf-8", errors="replace"))
        elif suffix == ".csv":
            st.dataframe(pd.read_csv(path, encoding="utf-8-sig").head(500), use_container_width=True, hide_index=True)
        elif suffix == ".json":
            st.json(json.loads(path.read_text(encoding="utf-8", errors="replace")))
        else:
            st.code(path.read_text(encoding="utf-8", errors="replace")[-20000:], language="text")
    except Exception as exc:
        st.warning(f"No se pudo mostrar el archivo aquí: {exc}")


def render_generated_files(state: dict[str, Any], key_prefix: str) -> None:
    files = files_created_by_job(state)
    if not files:
        return
    st.markdown("#### Archivos generados")
    folder = as_path(state["output_dir"]) if state.get("output_dir") else files[0].parent
    if st.button("📂 Abrir carpeta de resultados", key=f"{key_prefix}_folder"):
        open_in_system(folder)
    for index, path in enumerate(files):
        size = path.stat().st_size / 1024
        with st.expander(f"{path.name} · {size:.1f} KiB"):
            try:
                st.caption(f"Ubicación: {path.relative_to(ROOT)}")
            except ValueError:
                st.caption(f"Ubicación: {path}")
            left, right = st.columns(2)
            if left.button("Abrir con su programa", key=f"{key_prefix}_open_{index}", use_container_width=True):
                open_in_system(path)
            right.download_button("Descargar", path.read_bytes(), file_name=path.name,
                                  key=f"{key_prefix}_dl_{index}", use_container_width=True)
            if path.suffix.lower() in PREVIEW_TYPES:
                preview_file(path)
            else:
                st.caption("Este tipo de archivo no se puede ver aquí; usa «Abrir con su programa». "
                           "Las capturas PCAPNG se abren en Wireshark.")


def render_job_panel() -> None:
    state = load_job()
    if not state:
        st.info("Aún no se han iniciado procesos desde la interfaz.")
        return
    state = maybe_stop_broker_after_job(state)
    labels = {"starting": "Preparando", "running": "EN CURSO", "completed": "COMPLETADA", "failed": "TERMINADA CON ERROR", "interrupted": "INTERRUMPIDA"}
    status = state.get("status", "desconocido")
    st.markdown(f"**{state.get('label', state.get('mode', 'Proceso'))}** · `{labels.get(status, status)}`")
    started = state.get("started_at")
    finished = state.get("finished_at")
    try:
        start_dt = datetime.fromisoformat(str(started))
        end_dt = datetime.fromisoformat(str(finished)) if finished else datetime.now().astimezone()
        elapsed = max(0, int((end_dt - start_dt).total_seconds()))
        elapsed_text = f"{elapsed // 60} min {elapsed % 60} s"
    except Exception:
        elapsed_text = "—"
    cols = st.columns(3)
    cols[0].caption(f"Inicio: {started or '—'}")
    cols[1].caption(f"Tiempo transcurrido: {elapsed_text}")
    rc = state.get("return_code")
    cols[2].caption(f"Código de salida: {rc if rc is not None else '—'}")
    if state.get("task_description"):
        st.caption(state["task_description"])
    if state.get("output_dir"):
        st.caption(f"Resultados guardados en: `{state['output_dir']}`")
    if status == "running":
        st.warning("🟣 **LA TAREA SIGUE EN CURSO.** No inicies otra ejecución. Esta pantalla se actualiza automáticamente cada 2 segundos. La prueba termina cuando el estado cambie a COMPLETADA o TERMINADA CON ERROR.")
    elif status == "completed":
        st.success("✅ **¡Ejecución terminada correctamente!** Ya puedes revisar los resultados guardados.")
        if state.get("broker_stopped_after_job"):
            st.caption("El broker que esta prueba inició automáticamente también se cerró al finalizar.")
        if state.get("mode") == "capture" and state.get("capture_output"):
            captured_file = as_path(state["capture_output"])
            if captured_file.is_file():
                st.metric("Tamaño de la captura generada", f"{captured_file.stat().st_size / 1024:.1f} KiB")
                st.caption(f"Archivo PCAPNG: `{captured_file}`. Ya puedes usarlo en Capturar y analizar.")
        if state.get("mode") == "record-session" and state.get("output_dir"):
            root = as_path(state["output_dir"])
            session_files = list((root / "data" / "processed" / "experiments").glob("*.session.json"))
            if session_files:
                session = read_json(max(session_files, key=lambda p: p.stat().st_mtime), {}) or {}
                publisher = session.get("publisher", {}) or {}
                a, b, c = st.columns(3)
                a.metric("Mensajes publicados y confirmados", publisher.get("published_count", "—"))
                b.metric("Paquetes capturados", session.get("packet_rows", "—"))
                c.metric("Mensajes MQTT interpretados", session.get("mqtt_decoded_packet_rows", "—"))
        render_generated_files(state, "job")
    elif status in {"failed", "interrupted"}:
        st.error("La tarea terminó sin completarse. Revisa los registros; el código de salida y el error aparecen abajo.")
    log_path = state.get("log_file")
    recent_log = tail_log(log_path) if log_path else ""
    if (state.get("mode") == "record-session" and status == "failed"
            and "no contiene paquetes interpretables en los puertos del laboratorio" in recent_log.casefold()):
        st.warning(
            "Los mensajes MQTT se publicaron, pero la captura no registró paquetes interpretables "
            "del puerto del laboratorio. No es un fallo del publicador: revisa la interfaz de captura."
        )
        selected_interface = state.get("capture_interface_label") or state.get("capture_interface_id") or "(no registrada)"
        st.info(
            f"La prueba se envió a 127.0.0.1, pero TShark estaba capturando en **{selected_interface}**. "
            "Para tráfico hacia 127.0.0.1 debes seleccionar **Npcap Loopback Adapter** "
            "(suele aparecer como `\\Device\\NPF_Loopback` en la lista de TShark), no la tarjeta Wi-Fi. "
            "Vuelve a la Prueba rápida, que elige sola la interfaz de loopback."
        )
        st.caption(
            "El envío de mensajes y la captura son pasos distintos: el registro confirma las publicaciones, "
            "pero sin paquetes capturados no se puede extraer ni analizar la sesión."
        )
    if log_path:
        with st.expander("Ver registros recientes", expanded=status in {"running", "failed", "interrupted"}):
            st.code(recent_log or "No hay registros disponibles.", language="text")


@st.fragment(run_every="2s")
def live_job_panel() -> None:
    render_job_panel()


def format_pct(value: Any) -> str:
    if value is None:
        return "—"
    try:
        return f"{float(value) * 100:.1f}%"
    except (TypeError, ValueError):
        return "—"


def render_flow_metrics(metrics_path: Path) -> None:
    metrics = read_json(metrics_path, {})
    if not isinstance(metrics, dict) or not metrics:
        st.warning("No hay un archivo de métricas válido en esta carpeta.")
        return
    st.caption(f"Archivo de métricas: `{metrics_path.relative_to(ROOT) if metrics_path.is_relative_to(ROOT) else metrics_path}`")
    st.write(metrics.get("protocol", "Evaluación local por conexión TCP"))
    loso = metrics.get("loso_session_level", {})
    pooled = loso.get("pooled", {})
    if pooled:
        st.markdown("#### Validación LOSO · se deja una sesión fuera en cada ronda")
        a, b, c, d = st.columns(4)
        a.metric("Precisión", format_pct(pooled.get("precision")))
        b.metric("Sensibilidad", format_pct(pooled.get("recall")))
        c.metric("Puntuación F1", format_pct(pooled.get("f1")))
        d.metric("Exactitud", format_pct(pooled.get("accuracy")))
        e, f, g = st.columns(3)
        e.metric("Tasa de falsas alarmas", format_pct(loso.get("fpr")))
        f.metric("Escenario A1 detectado", f"{loso.get('A1_detected', '—')}/{loso.get('A1_total', '—')}")
        g.metric("Escenario A2 detectado", f"{loso.get('A2_detected', '—')}/{loso.get('A2_total', '—')}")
        st.caption(f"Intervalo de confianza del 95 % para la tasa de falsas alarmas: {loso.get('fpr_ci95', '—')} · AUC del escenario A1: {loso.get('auc_A1_stream_level', '—')} · AUC del escenario A2: {loso.get('auc_A2_stream_level', '—')}")
        matrix = pd.DataFrame(
            [[pooled.get("tn", 0), pooled.get("fp", 0)], [pooled.get("fn", 0), pooled.get("tp", 0)]],
            index=["Etiqueta real: legítimo", "Etiqueta real: anómalo"],
            columns=["Predicción: legítimo", "Predicción: anómalo"],
        )
        st.markdown("**Matriz de confusión · validación por sesión**")
        st.dataframe(localize_frame(matrix), use_container_width=True)
    hold = metrics.get("holdout_manual_v1_session_level", {})
    if hold:
        st.markdown("#### Prueba separada manual v1")
        a, b, c, d = st.columns(4)
        a.metric("Anomalías detectadas (TP)", hold.get("tp", "—"))
        b.metric("Legítimos reconocidos (TN)", hold.get("tn", "—"))
        c.metric("Falsas alarmas (FP)", hold.get("fp", "—"))
        d.metric("Anomalías no detectadas (FN)", hold.get("fn", "—"))
        hold_matrix = pd.DataFrame(
            [[hold.get("tn", 0), hold.get("fp", 0)], [hold.get("fn", 0), hold.get("tp", 0)]],
            index=["Etiqueta real: legítimo", "Etiqueta real: anómalo"],
            columns=["Predicción: legítimo", "Predicción: anómalo"],
        )
        st.dataframe(localize_frame(hold_matrix), use_container_width=True)
        if hold.get("warning"):
            st.warning(hold["warning"])
    st.markdown("#### Parámetros y alcance")
    st.write({"Características analizadas": [
                  "Duración de la conexión (s)", "Intervalo medio entre paquetes (s)", "Paquetes por segundo"
              ] if metrics.get("features") else [],
              "Cuantil experimental": metrics.get("quantile"),
              "Sesiones benignas de entrenamiento": metrics.get("benign_sessions"),
              "Sesiones del escenario A1": metrics.get("a1_sessions"),
              "Sesiones del escenario A2": metrics.get("a2_sessions"),
              "Flujos del escenario A2": metrics.get("a2_streams")})
    limitations = metrics.get("limitations", [])
    if limitations:
        with st.expander("Limitaciones experimentales que deben acompañar los resultados", expanded=True):
            for limitation in limitations:
                st.markdown(f"- {limitation}")


def page_header(eyebrow: str, title: str, subtitle: str) -> None:
    st.markdown(f'<div class="eyebrow">{eyebrow}</div>', unsafe_allow_html=True)
    st.title(title)
    st.caption(subtitle)


def purpose_note(message: str) -> None:
    """Muestra una explicación breve y uniforme para orientar al usuario."""
    import html

    st.markdown(
        '<div class="purpose-note"><span class="purpose-label">¿Para qué sirve?</span>'
        f'<p>{html.escape(message)}</p></div>',
        unsafe_allow_html=True,
    )


# -----------------------------------------------------------------------------
# Navegación
if "raw_dir" not in st.session_state:
    st.session_state.raw_dir = str(RAW_DEFAULT)
if "import_dir" not in st.session_state:
    st.session_state.import_dir = str(RAW_DEFAULT / "web_imports")
if "features_path" not in st.session_state:
    st.session_state.features_path = str(FEATURES_DEFAULT)

# ---------------------------------------------------------------------------
# Prueba rápida: todo el flujo con un solo botón.
# ---------------------------------------------------------------------------
LAB_USER = "iot_lab"
LAB_PASSWORD = "laboratorio-mqtt"
LAB_PASSWORD_MARK = ROOT / "broker" / ".clave_laboratorio"
QUICK_PROFILES = {
    "OPEN": {"port": 1883, "title": "Sin protección", "text": "Sin usuario ni cifrado. Cualquiera puede leer y publicar."},
    "AUTH": {"port": 1884, "title": "Con contraseña", "text": "Pide usuario y contraseña, pero todo viaja sin cifrar."},
    "TLS": {"port": 8883, "title": "Con contraseña y cifrado", "text": "Usuario, contraseña y TLS. El contenido viaja cifrado."},
}


def ensure_lab_ready(steps: list[str]) -> None:
    """Prepara configuraciones y la contraseña del laboratorio si faltan."""
    if not broker_config_for_port(1883).is_file():
        steps.append("Creando configuraciones y certificados del broker...")
        subprocess.run([sys.executable, "-m", "wifi_mqtt_agent", "setup-broker", "--root", str(ROOT)],
                       cwd=ROOT, capture_output=True, text=True, timeout=120, check=True)
    passwords = ROOT / "broker" / "passwords.txt"
    if not LAB_PASSWORD_MARK.is_file() or not passwords.is_file():
        mosquitto = find_mosquitto()
        if not mosquitto:
            raise RuntimeError("No se encontró Mosquitto. Ejecuta de nuevo iniciar_agente.bat.")
        passwd_tool = Path(mosquitto).with_name("mosquitto_passwd.exe")
        if not passwd_tool.is_file():
            passwd_tool = Path(mosquitto).with_name("mosquitto_passwd")
        steps.append(f"Creando el usuario de laboratorio {LAB_USER}...")
        subprocess.run([str(passwd_tool), "-b", "-c", str(passwords), LAB_USER, LAB_PASSWORD],
                       capture_output=True, text=True, timeout=30, check=True)
        LAB_PASSWORD_MARK.write_text("Contraseña fija de la prueba rápida.\n", encoding="utf-8")


def start_quick_test(profile: str, count: int = 20, interval_ms: int = 500) -> None:
    port = QUICK_PROFILES[profile]["port"]
    steps: list[str] = []
    tshark = find_tshark()
    if not tshark:
        raise RuntimeError("No se encontró TShark. Ejecuta de nuevo iniciar_agente.bat para instalar Wireshark.")
    loopback = find_loopback_interface(list_tshark_interfaces())
    if not loopback:
        raise RuntimeError("No se encontró el adaptador de loopback de Npcap. Reinstala Npcap marcando "
                           "«Support loopback traffic».")
    steps.append(f"Interfaz de captura detectada: {loopback[1]}")
    ensure_lab_ready(steps)

    # Solo hay un broker de la interfaz a la vez: si hay otro perfil abierto, se cierra.
    state = read_json(BROKER_STATE, {}) or {}
    if owned_broker_process(state) is not None and int(state.get("port", -1)) != port:
        stop_local_broker()
        steps.append(f"Broker del puerto {state.get('port')} cerrado.")
    started = start_local_broker(port)
    steps.append(started["message"])

    run_root = ROOT / "results" / "web_tests" / f"rapida_{profile.lower()}_{now_stamp()}"
    args = ["--interface", loopback[0], "--port", str(port), "--count", str(int(count)), "--interval", str(int(interval_ms) / 1000),
            "--host", "127.0.0.1", "--window-seconds", "5", "--tshark", tshark, "--root", str(run_root)]
    env: dict[str, str] = {}
    if port in {1884, 8883}:
        args += ["--username", LAB_USER, "--password-env", "WIFI_MQTT_AGENT_MQTT_PASSWORD"]
        env["WIFI_MQTT_AGENT_MQTT_PASSWORD"] = LAB_PASSWORD
    if port == 8883:
        args += ["--ca-file", str(ROOT / "certs" / "ca.crt")]
    launch_job("quick-test", args, f"Prueba rápida · perfil {profile}", output_dir=run_root, extra_env=env,
               task_details={"quick_profile": profile, "auto_stop_broker": True,
                             "broker_started_for_job": bool(started.get("started")),
                             "capture_interface_id": loopback[0], "capture_interface_label": loopback[1]})
    st.session_state["quick_steps"] = steps


SEVERITY_STYLE = {"CRITICA": ("🔴", "Crítica"), "ALTA": ("🟠", "Alta"), "MEDIA": ("🟡", "Media"),
                  "BAJA": ("🔵", "Baja"), "INFO": ("⚪", "Informativa")}


def render_quick_result(state: dict[str, Any]) -> None:
    run_root = as_path(state.get("output_dir", ""))
    session_files = list((run_root / "data" / "processed" / "experiments").glob("*.session.json"))
    if session_files:
        session = read_json(session_files[0], {}) or {}
        publisher = session.get("publisher", {}) or {}
        a, b, c = st.columns(3)
        a.metric("Mensajes confirmados", publisher.get("published_count", "—"))
        b.metric("Paquetes capturados", session.get("packet_rows", "—"))
        c.metric("Mensajes MQTT legibles", session.get("mqtt_decoded_packet_rows", "—"))
    findings_path = run_root / "analisis" / "agent_findings.csv"
    if not findings_path.is_file():
        st.info("No se generó el archivo de hallazgos. Revisa la consola.")
        return
    findings = pd.read_csv(findings_path, encoding="utf-8-sig")
    st.markdown("#### Lo que encontró el agente")
    for _, row in findings.iterrows():
        icon, label = SEVERITY_STYLE.get(str(row.get("severity", "")).upper(), ("⚪", str(row.get("severity", ""))))
        with st.container(border=True):
            st.markdown(f"{icon} **{label}: {row.get('title', '')}**")
            st.write(str(row.get("explanation", "")))
            st.caption(f"Recomendación: {row.get('recommendation', '')}")


# ---------------------------------------------------------------------------
# Prueba con un dispositivo externo, como un celular, por la red de la casa.
# ---------------------------------------------------------------------------
FIREWALL_RULE = "MQTT laboratorio WiFi-MQTT Agent"


def lan_addresses() -> list[tuple[str, str]]:
    """Direcciones IPv4 privadas del PC con el nombre de su adaptador."""
    import ipaddress
    import psutil
    found = []
    for name, addresses in psutil.net_if_addrs().items():
        for item in addresses:
            if item.family == socket.AF_INET:
                ip = ipaddress.ip_address(item.address)
                if ip.is_private and not ip.is_loopback and not ip.is_link_local:
                    found.append((name, item.address))
    return found


def run_as_admin(script: str) -> bool:
    """Ejecuta un script de PowerShell con permisos de administrador; Windows pide confirmación."""
    if os.name != "nt":
        st.info("Esta acción solo funciona en Windows.")
        return False
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    script_path = LOG_DIR / "firewall.ps1"
    script_path.write_text(script, encoding="utf-8")
    launcher = ("Start-Process powershell -Verb RunAs -Wait -ArgumentList "
                "('-NoProfile -ExecutionPolicy Bypass -File \"' + $env:FW_SCRIPT + '\"')")
    result = subprocess.run(["powershell", "-NoProfile", "-Command", launcher],
                            env={**os.environ, "FW_SCRIPT": str(script_path)},
                            capture_output=True, text=True, timeout=120)
    return result.returncode == 0


def firewall_rule_exists() -> bool:
    """Comprueba que la regla del firewall existe; el script de administrador puede fallar sin avisar."""
    if os.name != "nt":
        return False
    done = subprocess.run(
        ["powershell", "-NoProfile", "-Command",
         f"Get-NetFirewallRule -DisplayName '{FIREWALL_RULE}' -ErrorAction Stop | Out-Null"],
        capture_output=True, timeout=30)
    return done.returncode == 0


def open_firewall() -> bool:
    run_as_admin(
        f"Remove-NetFirewallRule -DisplayName '{FIREWALL_RULE}' -ErrorAction SilentlyContinue\n"
        f"New-NetFirewallRule -DisplayName '{FIREWALL_RULE}' -Direction Inbound -Protocol TCP "
        "-LocalPort 1883 -RemoteAddress LocalSubnet -Action Allow\n"
    )
    return firewall_rule_exists()


def close_firewall() -> bool:
    return run_as_admin(f"Remove-NetFirewallRule -DisplayName '{FIREWALL_RULE}' -ErrorAction SilentlyContinue\n")


@st.fragment(run_every="2s")
def lan_broker_activity() -> None:
    """Muestra solo las líneas del broker que importan: conexiones, mensajes y desconexiones."""
    log_path = LOG_DIR / "mosquitto-lan.log"
    if not log_path.is_file():
        st.caption("Todavía no hay actividad del broker.")
        return
    keep = ("New client connected", "Received PUBLISH", "disconnected", "Client ")
    lines = [line for line in log_path.read_text(encoding="utf-8", errors="replace").splitlines()
             if any(word in line for word in keep)]
    if not lines:
        st.caption("Ningún dispositivo externo se ha conectado todavía.")
        return
    st.code("\n".join(lines[-30:]), language="text")


def start_lan_test(interface: tuple[str, str], seconds: int, all_traffic: bool) -> None:
    tshark = find_tshark()
    if not tshark:
        raise RuntimeError("No se encontró TShark. Ejecuta de nuevo iniciar_agente.bat.")
    run_root = ROOT / "results" / "web_tests" / f"externo_{now_stamp()}"
    args = ["--interface", interface[0], "--duration", str(seconds), "--tshark", tshark,
            "--output", str(run_root / "captura" / "red.pcapng"), "--root", str(run_root)]
    if all_traffic:
        args.append("--all-traffic")
    launch_job("lan-test", args, "Prueba con dispositivo externo", output_dir=run_root,
               task_details={"capture_interface_id": interface[0], "capture_interface_label": interface[1]})


@st.fragment(run_every="2s")
def quick_console(expected_mode: str = "quick-test") -> None:
    state = maybe_stop_broker_after_job(load_job())
    if state.get("mode") != expected_mode:
        st.info("Cuando inicies una prueba, aquí aparecerá la consola.")
        return
    status = state.get("status")
    names = {"starting": "Preparando", "running": "En curso", "completed": "Terminada",
             "failed": "Terminada con error", "interrupted": "Interrumpida"}
    st.markdown(f"**{state.get('label', '')}** · {names.get(status, status)}")
    st.markdown("#### Consola")
    log_path = state.get("log_file")
    st.code(tail_log(log_path, 400) if log_path else "", language="text")
    if status == "completed":
        render_quick_result(state)
        render_generated_files(state, "quick")
    elif status in {"failed", "interrupted"}:
        st.error("La prueba no terminó. En la consola aparece el paso donde falló.")


@st.fragment(run_every="2s")
def sidebar_status_panel() -> None:
    state = maybe_stop_broker_after_job(load_job())
    status = state.get("status", "idle")
    color = "#bca2ff" if status in {"running", "starting"} else "#72c69a" if status == "completed" else "#e69a8f" if status in {"failed", "interrupted"} else "#9993a4"
    status_label = {"running": "TAREA EN CURSO", "starting": "PREPARANDO", "completed": "ÚLTIMA TAREA COMPLETADA", "failed": "ÚLTIMA TAREA CON ERROR", "interrupted": "TAREA INTERRUMPIDA"}.get(status, "SIN EJECUCIONES")
    st.markdown(f"<span class='status-pill' style='color:{color}'>{status_label}</span>", unsafe_allow_html=True)
    if status in {"running", "starting"} and state.get("label"):
        st.caption(str(state.get("label")))



with st.sidebar:
    st.markdown("<div class='eyebrow'>Centro de seguridad local</div>", unsafe_allow_html=True)
    st.markdown("## 🛡️ WiFi-MQTT Agent")
    st.caption("Aplicación local · los datos permanecen en este equipo")
    st.divider()
    PAGINAS_SIMPLES = ["Prueba rápida", "Dispositivo externo", "Resultados del proyecto"]
    PAGINAS_AVANZADAS = ["Preparar el laboratorio", "Capturar y analizar", "Evaluar los modelos", "Archivos e informes"]
    paginas = PAGINAS_SIMPLES + (PAGINAS_AVANZADAS if st.session_state.get("modo_avanzado", False) else [])
    section = st.radio("NAVEGACIÓN", paginas, label_visibility="collapsed")
    st.divider()
    st.toggle("Herramientas avanzadas", key="modo_avanzado", value=False,
              help="Añade cuatro páginas técnicas: preparar el laboratorio, capturar y analizar, evaluar los modelos y ver todos los archivos.")
    st.divider()
    sidebar_status_panel()
    st.markdown("<div class='small-muted' style='margin-top:14px'>Servidor enlazado a 127.0.0.1</div>", unsafe_allow_html=True)



def view_datos_pc() -> None:
    col1, col2 = st.columns(2)
    with col1:
        st.markdown("**Estado de tu conexión Wi-Fi**")
        st.caption("Guarda el nombre de la red a la que está conectado este Windows y la seguridad que informa el controlador.")
        if st.button("Guardar estado Wi-Fi", use_container_width=True, disabled=job_is_running() or os.name != "nt"):
            try:
                out = RAW_DEFAULT / "wifi-snapshot.txt"
                job_id = launch_job("wifi-snapshot", ["--output", str(out)], "Obtener estado Wi-Fi", output_dir=RAW_DEFAULT)
                st.success(f"Consulta iniciada · tarea {job_id}")
            except Exception as exc:
                st.error(str(exc))
        st.caption(f"Destino: `{RAW_DEFAULT / 'wifi-snapshot.txt'}`")

    with col2:
        st.markdown("**Redes Wi-Fi visibles**")
        st.caption("Guarda el listado de redes que Windows puede ver, con su autenticación y cifrado anunciados.")
        if st.button("Listar redes Wi-Fi visibles", use_container_width=True, disabled=job_is_running() or os.name != "nt"):
            try:
                out = RAW_DEFAULT / "wifi-survey.txt"
                job_id = launch_job("wifi-survey", ["--output", str(out)], "Reconocimiento pasivo de redes Wi-Fi", output_dir=RAW_DEFAULT)
                st.success(f"Consulta iniciada · tarea {job_id}")
            except Exception as exc:
                st.error(str(exc))
        st.caption(f"Destino: `{RAW_DEFAULT / 'wifi-survey.txt'}`")

    st.markdown("**Reconocimiento de equipos de la red local**")
    st.write("Este comando no barre toda la subred. Consulta los equipos que ya aparecen en la tabla ARP de Windows y verifica únicamente puertos MQTT habituales. Solo ejecútalo en una red propia o administrada por ti.")
    own_network = st.checkbox("Confirmo que esta red es mía o tengo autorización para revisarla", value=False)
    probe_anonymous = st.checkbox("Además, comprobar si los brokers MQTT sin TLS aceptan una conexión anónima (envía un único CONNECT sin credenciales)", value=False)
    include_ssdp = st.checkbox("Añadir descubrimiento UPnP/SSDP", value=False)
    if st.button("Reconocer equipos y brokers MQTT de mi red", use_container_width=True, disabled=job_is_running() or not own_network):
        try:
            out = RAW_DEFAULT / "lan-scan.json"
            args = ["--yes-own-network", "--output", str(out)]
            if probe_anonymous:
                args.append("--probe-anonymous")
            if include_ssdp:
                args.append("--ssdp")
            job_id = launch_job("lan-scan", args, "Reconocimiento autorizado de la red local", output_dir=RAW_DEFAULT)
            st.success(f"Reconocimiento iniciado · tarea {job_id}")
        except Exception as exc:
            st.error(str(exc))
    st.caption(f"Destino: `{RAW_DEFAULT / 'lan-scan.json'}` · contiene IP y MAC privadas de tu red; no publiques el archivo sin revisarlo.")

    st.info("El estado Wi-Fi, el listado de redes y el reconocimiento LAN describen la perspectiva del PC donde ejecutas la herramienta. No equivalen a modo monitor Wi-Fi ni detectan todos los dispositivos conectados al punto de acceso.")
    st.divider()
    st.markdown("### Estado de la tarea")
    live_job_panel()


def view_captura() -> None:
    st.markdown("### Capturar con TShark")
    st.write("Una captura es el archivo que contiene los paquetes observados. Puedes crearla desde aquí o guardarla manualmente en Wireshark. El comando del proyecto limita esta captura a TCP en los puertos MQTT habituales (1883, 1884 y 8883).")
    tshark_capture = find_tshark()
    capture_interfaces = list_tshark_interfaces() if tshark_capture else []
    if not tshark_capture:
        st.warning("Para capturar desde aquí instala Wireshark con TShark y Npcap. También puedes guardar un archivo `.pcapng` desde Wireshark y cargarlo en Capturar y analizar.")
    else:
        with st.form("tutorial_capture_form"):
            if capture_interfaces:
                capture_labels = {f"{number} · {description}": number for number, description in capture_interfaces}
                capture_label = st.selectbox("Interfaz donde escuchar", list(capture_labels), key="tutorial_capture_interface")
                capture_interface = capture_labels[capture_label]
            else:
                capture_interface = st.text_input("Identificador de interfaz TShark/Npcap", value="1", key="tutorial_capture_manual_interface")
            capture_col1, capture_col2 = st.columns(2)
            with capture_col1:
                capture_duration = st.number_input("Duración de la captura (segundos)", min_value=1, max_value=3600, value=30, step=5)
            with capture_col2:
                capture_name = st.text_input("Nombre del archivo", value="captura_mqtt_tutorial.pcapng")
            do_capture = st.form_submit_button("Iniciar captura PCAPNG", disabled=job_is_running() or not bool(tshark_capture), use_container_width=True)
        st.caption("Para el broker local de este PC, selecciona la interfaz `Npcap Loopback Adapter`. Para tráfico que pasa por tu Wi-Fi/Ethernet, selecciona esa interfaz; solo verás los paquetes que llegan a ella y que el sistema operativo permite capturar.")
        if do_capture:
            safe_capture_name = safe_name(capture_name)
            if not safe_capture_name.lower().endswith(".pcapng"):
                safe_capture_name += ".pcapng"
            capture_output = RAW_DEFAULT / "tutorial_captures" / safe_capture_name
            if capture_output.exists():
                capture_output = capture_output.with_name(f"{capture_output.stem}_{now_stamp()}{capture_output.suffix}")
            try:
                task_id = launch_job("capture", ["--interface", str(capture_interface).strip(), "--duration", str(int(capture_duration)), "--output", str(capture_output), "--tshark", str(tshark_capture)], "Captura PCAPNG de tráfico MQTT", output_dir=capture_output.parent, source_file=None,
                                     task_details={"task_description": f"Interfaz {capture_interface} · puertos TCP 1883/1884/8883 · {int(capture_duration)} segundos.", "capture_output": str(capture_output)})
                st.success(f"Captura iniciada · tarea {task_id}. El estado cambiará a COMPLETADA cuando TShark cierre el archivo.")
            except Exception as exc:
                st.error(str(exc))
    with st.expander("Guardar una captura manualmente desde Wireshark", expanded=False):
        st.markdown("""
1. Abre **Wireshark** en el mismo equipo donde pasa el tráfico que quieres observar.
2. Elige la interfaz correcta: `Npcap Loopback Adapter` para el broker local, o Wi-Fi/Ethernet para el tráfico visible en esa interfaz.
3. Inicia la captura. Para filtrar después, puedes usar el filtro de visualización `tcp.port == 1883 || tcp.port == 1884 || tcp.port == 8883`.
4. Cuando tengas suficiente tráfico, pulsa **Detener** (cuadrado rojo).
5. Ve a **Archivo → Guardar como**, selecciona el formato **pcapng** y guarda el archivo.
6. En esta aplicación abre **Capturar y analizar**, paso 2, selecciona el `.pcapng` y pulsa **Guardar capturas seleccionadas**. Después ve al paso **3 · Análisis**.

La captura de Wireshark puede incluir otros protocolos si no aplicas un filtro de captura. Revisa el contenido antes de compartirla: puede contener IP privadas, nombres de red y metadatos de dispositivos.
""")
    st.caption("Las capturas del botón se guardan en `data/raw/tutorial_captures/` y quedan disponibles para el análisis si seleccionas `data/raw/` como carpeta de entrada.")

    st.divider()
    st.markdown("### Importar archivos de captura")
    st.markdown("### Carpetas locales")
    raw_text = st.text_input("Carpeta que contiene las capturas para analizar", key="raw_dir", help="El CLI recorre esta carpeta y sus subcarpetas en busca de archivos .pcapng.")
    import_text = st.text_input("Carpeta donde se guardarán las capturas importadas", key="import_dir")
    raw_path = as_path(raw_text)
    import_path = as_path(import_text)
    pcapng_count, pcap_count = count_captures(raw_path)
    a, b, c = st.columns(3)
    a.metric("Archivos PCAPNG", pcapng_count)
    b.metric("Archivos PCAP clásicos", pcap_count)
    c.metric("Carpeta encontrada", "Sí" if raw_path.is_dir() else "No")
    if not raw_path.is_dir():
        st.warning("La ruta de análisis no existe o no es una carpeta. Corrígela antes de ejecutar analyze.")
    st.caption("Streamlit no puede abrir un selector de carpetas del sistema en el navegador. Pega aquí la ruta local; el proceso se ejecuta en este mismo equipo.")

    st.divider()
    st.markdown("### Importar PCAP / PCAPNG")
    uploads = st.file_uploader("Selecciona una o varias capturas", type=["pcap", "pcapng"], accept_multiple_files=True)
    if st.button("Guardar capturas seleccionadas", disabled=not bool(uploads), use_container_width=False):
        import_path.mkdir(parents=True, exist_ok=True)
        manifest_path = import_path / ".web_import_manifest.json"
        manifest = read_json(manifest_path, {}) or {}
        saved, duplicates, errors = [], [], []
        for upload in uploads or []:
            suffix = Path(upload.name).suffix.lower()
            if suffix not in {".pcap", ".pcapng"}:
                continue
            content = upload.getvalue()
            digest = hashlib.sha256(content).hexdigest()
            if digest in manifest:
                duplicates.append(manifest[digest])
                continue
            target_folder = import_path / "originals" if suffix == ".pcap" else import_path
            target_folder.mkdir(parents=True, exist_ok=True)
            base = safe_name(upload.name)
            stem = Path(base).stem
            target = target_folder / f"{stem}_{digest[:10]}{suffix}"
            try:
                target.write_bytes(content)
                manifest[digest] = str(target)
                saved.append(str(target))
            except OSError as exc:
                errors.append(f"{upload.name}: {exc}")
        write_json(manifest_path, manifest)
        if saved:
            st.success(f"{len(saved)} archivo(s) importado(s).")
            for item in saved:
                st.code(item)
        if duplicates:
            st.info(f"Se omitieron {len(duplicates)} archivo(s) ya importado(s), identificados por SHA-256.")
        if errors:
            st.error("\n".join(errors))

    originals_dir = import_path / "originals"
    pending_pcaps = sorted(originals_dir.glob("*.pcap")) if originals_dir.exists() else []
    converted_dir = import_path / "converted"
    already_converted = {p.stem for p in converted_dir.glob("*.pcapng")} if converted_dir.exists() else set()
    pending_pcaps = [p for p in pending_pcaps if p.stem not in already_converted]
    st.markdown("### Conversión de PCAP clásico")
    st.caption("El motor `analyze` existente consume PCAPNG. Los PCAP originales se conservan en `originals/`; TShark crea una copia PCAPNG en `converted/` para el análisis.")
    tshark = find_tshark()
    if not tshark:
        st.warning("TShark no está disponible en PATH ni en la ruta estándar de Wireshark. La importación se conserva, pero no se puede convertir PCAP clásico todavía.")
    elif pending_pcaps:
        selected_pcap = st.selectbox("Archivo PCAP que se convertirá", pending_pcaps, format_func=lambda p: p.name)
        if st.button("Convertir copia a PCAPNG", disabled=job_is_running()):
            target = converted_dir / f"{selected_pcap.stem}.pcapng"
            try:
                job_id = launch_job("convert-pcap", [tshark, str(selected_pcap), str(target)], "Conversión PCAP → PCAPNG", output_dir=converted_dir, source_file=selected_pcap)
                st.success(f"Conversión iniciada · tarea {job_id}")
            except Exception as exc:
                st.error(str(exc))
    else:
        st.caption("No hay archivos PCAP clásicos pendientes de conversión en esta carpeta.")

    st.markdown("### Archivos visibles en la carpeta de análisis")
    captures = list_capture_files(raw_path)
    if captures:
        rows = [{"Archivo": p.name, "Formato": p.suffix.upper(), "Ruta": str(p), "Tamaño (MiB)": round(p.stat().st_size / (1024 * 1024), 2), "Modificado": datetime.fromtimestamp(p.stat().st_mtime).astimezone().strftime("%Y-%m-%d %H:%M:%S")} for p in captures[:250]]
        st.dataframe(localize_frame(pd.DataFrame(rows)), use_container_width=True, hide_index=True)
        if len(captures) > 250:
            st.caption(f"Mostrando 250 de {len(captures)} archivos.")
    else:
        st.info("No se encontraron archivos PCAP/PCAPNG en la carpeta seleccionada.")
    st.divider()
    st.markdown("### Estado de la conversión")
    live_job_panel()



def all_capture_files() -> list[Path]:
    """Todas las capturas PCAPNG del proyecto, la más reciente primero."""
    found = []
    for folder in (RAW_DEFAULT, ROOT / "results" / "web_tests"):
        if folder.is_dir():
            found += [p for p in folder.rglob("*.pcapng") if p.is_file()]
    return sorted(found, key=lambda p: p.stat().st_mtime, reverse=True)


def capture_label(path: Path) -> str:
    when = datetime.fromtimestamp(path.stat().st_mtime).strftime("%Y-%m-%d %H:%M")
    origin = "Dispositivo externo" if "externo_" in str(path) else "Prueba rápida" if "rapida_" in str(path) else "Laboratorio"
    return f"{when} · {origin} · {path.name} · {path.stat().st_size / 1024:.0f} KiB"


ALL_LAB_CAPTURES = "Todas las capturas del laboratorio (data/raw)"


def view_analisis() -> None:
    captures = all_capture_files()
    choice = st.selectbox("Captura que quieres analizar", [ALL_LAB_CAPTURES, *captures],
                          format_func=lambda item: item if isinstance(item, str) else capture_label(item),
                          help="Las capturas de la Prueba rápida y de Dispositivo externo también aparecen aquí.")
    with st.form("analyze_form"):
        with st.expander("Opciones avanzadas"):
            raw_dir = st.text_input("Carpeta de capturas, si eliges «Todas»", key="raw_dir")
            f1, f2 = st.columns(2)
            with f1:
                features = st.text_input("Archivo CSV de características (opcional)", key="features_path")
                wifi_snapshot = st.text_input("Archivo con el estado de la conexión Wi-Fi", value=str(RAW_DEFAULT / "wifi-snapshot.txt"))
                wifi_survey = st.text_input("Archivo con redes Wi-Fi detectadas", value=str(RAW_DEFAULT / "wifi-survey.txt"))
            with f2:
                lan_scan = st.text_input("Archivo de reconocimiento de la red local", value=str(RAW_DEFAULT / "lan-scan.json"))
                st.text_input("Carpeta donde se guardarán los resultados", value=str(ROOT / "results" / "web_runs"), disabled=True)
        run_analyze = st.form_submit_button("▶ Iniciar análisis", disabled=job_is_running(), use_container_width=True)

    single = None if isinstance(choice, str) else choice
    raw_path = as_path(raw_dir)
    capture_total = 1 if single else count_captures(raw_path)[0]
    st.caption(f"Capturas PCAPNG que se procesarán: **{capture_total}**")
    if run_analyze:
        if single is None and not raw_path.is_dir():
            st.error("La carpeta de capturas no existe.")
        elif capture_total == 0:
            st.error("No hay archivos .pcapng para el comando analyze. Importa PCAPNG o convierte los PCAP clásicos con TShark.")
        else:
            run_id = f"{now_stamp()}_{uuid.uuid4().hex[:6]}"
            output_dir = ROOT / "results" / "web_runs" / f"analyze_{run_id}"
            if single is not None:
                # analyze trabaja con carpetas: se copia la captura elegida a una carpeta propia.
                raw_path = output_dir / "captura"
                raw_path.mkdir(parents=True, exist_ok=True)
                shutil.copy2(single, raw_path / single.name)
            cli_args = [
                "--raw-dir", str(raw_path),
                "--features", str(as_path(features)),
                "--wifi-snapshot", str(as_path(wifi_snapshot)),
                "--wifi-survey", str(as_path(wifi_survey)),
                "--lan-scan", str(as_path(lan_scan)),
                "--output-dir", str(output_dir),
            ]
            try:
                label = f"Análisis de {single.name}" if single is not None else "Análisis completo del agente"
                job_id = launch_job("analyze", cli_args, label, output_dir=output_dir, source_file=single)
                st.success(f"Análisis iniciado · tarea {job_id}")
            except Exception as exc:
                st.error(str(exc))
    st.markdown("### Estado y registros de la ejecución")
    live_job_panel()
    state = load_job()
    if state.get("mode") == "analyze" and state.get("output_dir") and state.get("status") == "completed":
        st.markdown("### Salida generada")
        latest_dir = as_path(state["output_dir"])
        if (latest_dir / "agent_report.md").exists():
            st.download_button("Descargar informe Markdown", (latest_dir / "agent_report.md").read_bytes(), file_name="agent_report.md", mime="text/markdown")
            with st.expander("Vista previa del informe", expanded=False):
                st.markdown((latest_dir / "agent_report.md").read_text(encoding="utf-8", errors="replace"))

    st.divider()
    st.markdown("### Inventario de clientes MQTT (opcional)")
    st.write("El tipo de dispositivo es una estimación heurística basada en el identificador MQTT, los temas y la cadencia. No garantiza fabricante ni modelo. En TLS el contenido MQTT está cifrado, por lo que la identificación puede ser limitada.")
    raw_choice = st.text_input("Carpeta con PCAPNG para inventario", value=str(RAW_DEFAULT), key="tutorial_devices_raw")
    if st.button("Crear inventario de clientes MQTT", use_container_width=True, disabled=job_is_running() or not list_capture_files(as_path(raw_choice))):
        output_dir = ROOT / "results" / "web_runs" / f"inventario_dispositivos_{now_stamp()}_{uuid.uuid4().hex[:6]}"
        output_file = output_dir / "devices.csv"
        try:
            job_id = launch_job("devices", ["--raw-dir", str(as_path(raw_choice)), "--output", str(output_file)], "Inventario de clientes y dispositivos MQTT", output_dir=output_dir)
            st.success(f"Inventario iniciado · tarea {job_id}")
        except Exception as exc:
            st.error(str(exc))
    st.caption("El análisis principal también genera automáticamente `agent_devices.csv` en la carpeta de resultados de la ejecución.")



def view_hallazgos() -> None:
    st.caption("Aquí aparece cada Prueba rápida terminada y cada análisis del paso 3, apenas el proceso llega a COMPLETADA. Elige una ejecución, filtra por severidad y abre cada hallazgo para ver su evidencia y recomendación.")
    analysis_runs = list_analysis_runs()
    selected_record: dict[str, Any] = {}
    selected_capture_id = ""
    linked_session: tuple[Path, Path, dict[str, Any]] | None = None
    if analysis_runs:
        def analysis_run_label(item: tuple[Path, dict[str, Any]]) -> str:
            candidate, record = item
            finished = str(record.get("finished_at", record.get("started_at", "")))[:19].replace("T", " ")
            source = str(record.get("source_file") or "").replace("\\", "/").rsplit("/", 1)[-1]
            description = record.get("label") or "Análisis de capturas"
            suffix = f" · {source}" if source else ""
            return f"{finished} · {description}{suffix} · {candidate.name}"
        selected_run = st.selectbox(
            "Ejecución que quieres consultar",
            analysis_runs,
            index=0,
            format_func=analysis_run_label,
            help="Cada análisis se conserva por separado. El más reciente aparece seleccionado al abrir esta página.",
        )
        out_dir, selected_record = selected_run
        source = str(selected_record.get("source_file") or "").replace("\\", "/")
        selected_capture_id = Path(source.rsplit("/", 1)[-1]).stem if source else ""
        linked_session = find_lab_session_for_analysis(selected_record)
    else:
        out_dir = latest_analysis_dir()
    findings = read_findings(out_dir)
    if linked_session is not None:
        session_root, _session_path, linked_data = linked_session
        manifest_path = resolve_session_artifact(linked_data, session_root, "manifest_json")
        linked_manifest = read_json(manifest_path, {}) or {}
        _packets_path, linked_packets = read_packet_frame(linked_data, session_root)
        linked_metrics = summarize_execution_metrics(
            session=linked_data, manifest=linked_manifest, packets=linked_packets,
            inventory=read_inventory(out_dir),
            findings=findings if (out_dir / "agent_findings.csv").is_file() else None,
            capture_id=str(linked_data.get("capture_id", selected_capture_id)),
        )
        render_execution_summary(linked_metrics)
        st.caption(f"Perfil {linked_metrics.get('security_profile') or '—'} · puerto {linked_metrics.get('broker_port') or '—'}.")
    elif selected_capture_id:
        inventory = read_inventory(out_dir)
        inventory_row = next((row for row in inventory if str(row.get("capture", "")) == selected_capture_id), None)
        if inventory_row:
            st.markdown("### Resumen de la ejecución")
            summary_1 = st.columns(3)
            summary_1[0].metric("Flujos TCP analizados", inventory_row.get("tcp_streams", "—"))
            summary_1[1].metric("Paquetes TCP", inventory_row.get("tcp_packets", "—"))
            summary_1[2].metric("Hallazgos únicos", findings[findings.get("capture", pd.Series(dtype=str)).astype(str).isin([selected_capture_id, "(global)"])]["finding_id"].nunique() if "finding_id" in findings else "—")
            st.caption("Esta ejecución no tiene un manifiesto de prueba guiada asociado; por eso los contadores de mensajes enviados/confirmados no se muestran.")
    if findings.empty:
        st.info("No hay `agent_findings.csv` disponible. Ejecuta primero el análisis o revisa results/agent.")
    else:
        st.caption(f"Fuente de datos: `{out_dir / 'agent_findings.csv'}` · {len(findings)} hallazgos")
        counts = findings.groupby("severity").size().reindex(SEVERITY_ORDER, fill_value=0).rename("Cantidad").rename_axis("Severidad").reset_index()
        st.dataframe(localize_frame(counts), use_container_width=True, hide_index=True)
        sev_options = ["Todas"] + [s for s in SEVERITY_ORDER if s in set(findings["severity"].astype(str))]
        selected_severity = st.selectbox("Filtrar por severidad", sev_options)
        filtered = findings if selected_severity == "Todas" else findings[findings["severity"] == selected_severity]
        visible_columns = [c for c in ["severity", "title", "capture", "finding_id", "cwe", "status", "evidence"] if c in filtered.columns]
        visible = filtered[visible_columns].rename(columns={
            "severity": "Severidad", "title": "Hallazgo", "capture": "Captura",
            "finding_id": "Identificador", "cwe": "CWE", "status": "Estado", "evidence": "Evidencia",
        })
        st.dataframe(localize_frame(visible), use_container_width=True, hide_index=True, height=360)
        options = list(filtered.index)
        def finding_label(idx: int) -> str:
            row = filtered.loc[idx]
            return f"[{row.get('severity', '')}] {row.get('title', '')} · {row.get('capture', '')}"
        if options:
            choice = st.selectbox("Inspeccionar evidencia", options, format_func=finding_label)
            row = filtered.loc[choice]
            st.markdown(f"### {row.get('title', 'Hallazgo')}")
            st.caption(f"Severidad: {row.get('severity', '')} · Código: {row.get('finding_id', '')} · CWE: {row.get('cwe', 'Sin CWE')} · Estado: {row.get('status', '—')}")
            st.markdown("**Qué observó el agente**")
            st.info(str(row.get("evidence", "—")))
            st.markdown("**Qué significa**")
            st.write(str(row.get("explanation", "—")))
            st.markdown("**Qué se recomienda hacer**")
            st.markdown(str(row.get("recommendation", "—")))
    st.caption("Las explicaciones proceden del catálogo original del agente. La interfaz no inventa ni modifica las reglas de detección.")



def view_ayuda() -> None:
    st.markdown("### 1. ¿De dónde salen los archivos?")
    st.markdown("""
| Archivo | Cómo se obtiene | Ruta predeterminada | Qué aporta |
|---|---|---|---|
| `wifi-snapshot.txt` | Botón **Guardar estado Wi-Fi** de abajo; consulta `netsh wlan show interfaces` | `data/raw/wifi-snapshot.txt` | SSID, autenticación, cifrado y radio reportados por el adaptador Wi-Fi de este PC |
| `wifi-survey.txt` | Botón **Listar redes Wi-Fi visibles**; consulta `netsh wlan show networks mode=bssid` | `data/raw/wifi-survey.txt` | Redes cercanas que Windows anuncia y el tipo de seguridad reportado |
| `lan-scan.json` | Botón **Reconocer equipos de mi LAN**; lee la tabla ARP y comprueba puertos MQTT conocidos | `data/raw/lan-scan.json` | Equipos que ya aparecen en ARP y puertos 1883/1884/8883 accesibles |
| `*.pcapng` | Capturas de Wireshark/TShark o pruebas MQTT de la **Prueba rápida** | `data/raw/` o subcarpetas | Paquetes y flujos observados; es la entrada principal del análisis |
| `agent_devices.csv` | Lo genera automáticamente `analyze` a partir de las capturas | Carpeta de resultados de cada análisis | Clientes MQTT y tipo de dispositivo estimado mediante heurísticas |
| `*.packets.csv` y `*.windows.csv` | Los genera la extracción de cada PCAPNG | `data/processed/captures/` o carpeta de la prueba | Detalle por paquete y características agregadas por ventanas/flujos |
| `flow_anomaly_local_metrics.json` | Lo genera **Evaluar los modelos** al ejecutar su evaluación | `results/web_runs/evaluate_flow_*/` | Métricas LOSO, holdout, matriz de confusión y limitaciones |
| `*.session.json` | Lo genera cada **Prueba rápida** | `results/web_tests/<prueba>/data/processed/experiments/` | Perfil, parámetros, publicaciones y recuentos de paquetes |
""")
    st.info("Los botones siguientes crean los archivos auxiliares directamente en el proyecto. Ejecútalos desde el PC que quieres describir; no son archivos que debas descargar de Internet.")
    with st.expander("Comandos equivalentes para PowerShell", expanded=False):
        st.markdown("Si prefieres hacerlo fuera de la interfaz, abre PowerShell en la carpeta del proyecto y activa `.venv` antes de ejecutar estos comandos:")
        st.code("""python -m wifi_mqtt_agent wifi-snapshot --output data/raw/wifi-snapshot.txt
python -m wifi_mqtt_agent wifi-survey --output data/raw/wifi-survey.txt
python -m wifi_mqtt_agent lan-scan --yes-own-network --output data/raw/lan-scan.json
python -m wifi_mqtt_agent devices --raw-dir data/raw --output results/agent/devices.csv
python -m wifi_mqtt_agent capture --list-interfaces
python -m wifi_mqtt_agent capture --interface 1 --duration 30 --output data/raw/captura-mqtt.pcapng
python -m wifi_mqtt_agent extract-pcap data/raw/captura-mqtt.pcapng --output-dir data/processed/captures""", language="powershell")
        st.caption("Cambia `--interface 1` por el identificador que muestre la lista de interfaces. El reconocimiento LAN debe ejecutarse únicamente en una red propia o autorizada. Para ejecutar `devices` o `extract-pcap`, instala Wireshark/TShark cuando corresponda.")
    with st.expander("¿Cuáles son obligatorios y cuáles opcionales?", expanded=False):
        st.markdown("""
- **Obligatorio para el análisis de tráfico:** al menos una captura `.pcapng` dentro de la carpeta elegida en **Capturar y analizar**.
- **Contexto Wi-Fi del PC:** `wifi-snapshot.txt` y `wifi-survey.txt`; se generan con los botones del paso 1.
- **Contexto de la red local:** `lan-scan.json`; es opcional y requiere autorización sobre esa red.
- **Comportamiento por ventanas:** el CSV de características solo se usa si ya existe un conjunto preparado; no escribas sus columnas manualmente.
- **Inventario MQTT:** `agent_devices.csv` se crea automáticamente al ejecutar `analyze` sobre PCAPNG.

La encuesta de redes Wi-Fi no captura tramas 802.11. Para analizar beacons/RSN/SAE con `wifi80211`, necesitas un PCAPNG que realmente contenga tramas 802.11 (por ejemplo, una captura compatible en modo monitor).
""")



def view_flow() -> None:
    st.markdown("### Evaluación local por conexión TCP")
    with st.expander("¿Qué mide esta evaluación?", expanded=False):
        st.write("¿Para qué sirve? Para comprobar si un modelo no supervisado puede distinguir el patrón temporal de conexiones TCP conocidas como normales frente a dos escenarios de laboratorio (A1 y A2). No sustituye el análisis principal y no vigila la red en tiempo real.")
        st.markdown("**¿Qué observa?** Solo tres medidas temporales por conexión: duración, intervalo medio entre paquetes y paquetes por segundo. Usa las direcciones y puertos únicamente para agrupar paquetes que pertenecen a la misma conexión; no los introduce como características del modelo. No lee el contenido MQTT/TLS ni demuestra que exista una vulnerabilidad o un ataque.")
        st.markdown("**¿Con qué datos trabaja?** Usa las capturas experimentales de `data/raw/sessions/` junto con las etiquetas de `data/processed/experiments/sessions.csv` y `batch_plan.csv`. El conjunto descrito por el módulo contiene 35 sesiones benignas y 13 anómalas; las etiquetas A1/A2 proceden del plan experimental.")
        st.markdown("**¿Qué significan sus pruebas?** LOSO deja una sesión benigna fuera en cada ronda para medir falsas alarmas. El holdout manual prueba cinco sesiones separadas y el propio informe advierte que es ilustrativo por su tamaño pequeño. La evaluación no representa una validación en una red doméstica real.")
    metrics_path = latest_flow_metrics()
    if metrics_path:
        with st.expander("Últimas métricas disponibles", expanded=True):
            render_flow_metrics(metrics_path)
    else:
        st.info("Todavía no hay métricas guardadas. Ejecuta la evaluación para generar el primer informe.")

    st.divider()
    st.markdown("### Ejecutar evaluación")
    st.warning("La evaluación puede tardar. La ejecución se realiza en segundo plano. Cada corrida usa una carpeta de resultados nueva; el archivo del modelo preexistente se restaura al finalizar.")
    if st.button("▶ Ejecutar evaluación", disabled=job_is_running(), use_container_width=False):
        run_id = f"{now_stamp()}_{uuid.uuid4().hex[:6]}"
        output_dir = ROOT / "results" / "web_runs" / f"evaluate_flow_{run_id}"
        try:
            job_id = launch_job("evaluate-flow", ["--output-dir", str(output_dir)], "Evaluación del bosque de aislamiento", output_dir=output_dir)
            st.success(f"Evaluación iniciada · tarea {job_id}")
        except Exception as exc:
            st.error(str(exc))
    st.markdown("### Estado, registros y resultado de la última ejecución")
    live_job_panel()
    state = load_job()
    if state.get("mode") == "evaluate-flow" and state.get("status") == "completed" and state.get("output_dir"):
        new_metrics = as_path(state["output_dir"]) / "flow_anomaly_local_metrics.json"
        if new_metrics.exists():
            st.markdown("### Métricas de esta corrida")
            render_flow_metrics(new_metrics)


def view_sintetico() -> None:
    st.markdown("### Evaluación sobre el conjunto sintético etiquetado")
    st.write("Esta evaluación no envía paquetes de red. Ejecuta el evaluador original sobre la partición de prueba del dataset sintético existente y conserva métricas y predicciones en una carpeta nueva.")
    dataset_path = ROOT / "data" / "processed" / "events_synthetic.csv"
    model_path = ROOT / "models" / "isolation_forest_synthetic_720.joblib"
    left, right = st.columns(2)
    left.metric("Eventos del conjunto", len(pd.read_csv(dataset_path)) if dataset_path.is_file() else "No disponible")
    right.metric("Modelo disponible", "Sí" if model_path.is_file() else "No")
    if st.button("▶ Ejecutar evaluación del conjunto sintético", disabled=job_is_running() or not dataset_path.is_file() or not model_path.is_file()):
        output_dir = ROOT / "results" / "web_runs" / f"evaluacion_sintetica_{now_stamp()}_{uuid.uuid4().hex[:6]}"
        args = ["--dataset", str(dataset_path), "--model", str(model_path), "--output-dir", str(output_dir)]
        try:
            job_id = launch_job("evaluate", args, "Evaluación del clasificador sobre datos sintéticos", output_dir=output_dir)
            st.success(f"Evaluación iniciada · tarea {job_id}")
        except Exception as exc:
            st.error(str(exc))

    eval_dir = latest_synthetic_evaluation()
    if eval_dir:
        st.markdown(f"#### Última evaluación guardada · `{eval_dir.name}`")
        try:
            scored = pd.read_csv(eval_dir / "test_scored.csv", encoding="utf-8-sig")
            labels = pd.to_numeric(scored["label_suspicious"], errors="coerce").fillna(0).astype(int)
            preds = pd.to_numeric(scored["hybrid_alert"], errors="coerce").fillna(0).astype(int)
            benign_ok = int(((labels == 0) & (preds == 0)).sum())
            anomaly_ok = int(((labels == 1) & (preds == 1)).sum())
            false_positive = int(((labels == 0) & (preds == 1)).sum())
            false_negative = int(((labels == 1) & (preds == 0)).sum())
            c1, c2, c3, c4 = st.columns(4)
            c1.metric("Legítimos bien clasificados", benign_ok)
            c2.metric("Anómalos detectados", anomaly_ok)
            c3.metric("Falsas alarmas", false_positive)
            c4.metric("Anomalías no detectadas", false_negative)
            cm = pd.DataFrame(
                [[benign_ok, false_positive], [false_negative, anomaly_ok]],
                index=["Etiqueta real: legítimo", "Etiqueta real: anómalo"],
                columns=["Predicción: legítimo", "Predicción: anómalo"],
            )
            st.markdown("**Matriz de confusión del sistema híbrido**")
            st.dataframe(localize_frame(cm), use_container_width=True)
            if (eval_dir / "metrics.csv").is_file():
                metrics = pd.read_csv(eval_dir / "metrics.csv")
                metrics = metrics.rename(columns={
                    "detector": "Detector", "precision_pct": "Precisión (%)", "recall_pct": "Sensibilidad (%)",
                    "f1_pct": "Puntuación F1 (%)", "accuracy_pct": "Exactitud (%)", "fpr_pct": "Falsas alarmas (%)",
                    "tn": "Legítimos reconocidos (TN)", "fp": "Falsas alarmas (FP)",
                    "fn": "Anomalías no detectadas (FN)", "tp": "Anomalías detectadas (TP)",
                })
                if "Detector" in metrics:
                    metrics["Detector"] = metrics["Detector"].map({
                        "Solo reglas": "Solo reglas", "Solo Isolation Forest": "Solo bosque de aislamiento",
                        "Sistema híbrido": "Sistema híbrido",
                    }).fillna(metrics["Detector"])
                st.markdown("**Comparación de detectores**")
                st.dataframe(localize_frame(metrics), use_container_width=True, hide_index=True)
            scored = scored.copy()
            def outcome(row: pd.Series) -> str:
                real = int(row["label_suspicious"])
                predicted = int(row["hybrid_alert"])
                if real == 0 and predicted == 0:
                    return "Legítimo correctamente reconocido"
                if real == 1 and predicted == 1:
                    return "Anomalía detectada"
                if real == 0 and predicted == 1:
                    return "Falsa alarma"
                return "Anomalía no detectada"
            scored["resultado_interpretado"] = scored.apply(outcome, axis=1)
            scenario_names = {
                "normal": "Tráfico normal", "legitimate_irregular": "Variación legítima",
                "insecure_mqtt": "MQTT sin protección", "auth_anomaly": "Anomalía de autenticación",
                "behavior_anomaly": "Anomalía de comportamiento",
            }
            if "scenario" in scored:
                scored["scenario"] = scored["scenario"].map(scenario_names).fillna(scored["scenario"])
            if "hybrid_reasons" in scored:
                scored["hybrid_reasons"] = (scored["hybrid_reasons"].astype(str)
                    .str.replace("HIGH_PUBLISH_FREQUENCY", "Frecuencia de publicación alta", regex=False)
                    .str.replace("FREQUENT_SHORT_CONNECTIONS", "Conexiones cortas frecuentes", regex=False)
                    .str.replace("NO_RULE_TRIGGERED", "Ninguna regla superó el umbral", regex=False))
            filter_options = ["Todos", "Legítimo correctamente reconocido", "Anomalía detectada", "Falsa alarma", "Anomalía no detectada"]
            selected_outcome = st.selectbox("Filtrar eventos por resultado", filter_options)
            visible = scored if selected_outcome == "Todos" else scored[scored["resultado_interpretado"] == selected_outcome]
            columns = [c for c in ["event_id", "scenario", "label_suspicious", "hybrid_alert", "hybrid_severity", "resultado_interpretado", "hybrid_reasons"] if c in visible]
            visible = visible[columns].rename(columns={
                "event_id": "Evento", "scenario": "Escenario", "label_suspicious": "Etiqueta real (0 = legítimo, 1 = anómalo)",
                "hybrid_alert": "Predicción del sistema (0 = legítimo, 1 = alerta)", "hybrid_severity": "Severidad", 
                "resultado_interpretado": "Resultado", "hybrid_reasons": "Motivo de la alerta",
            })
            st.markdown("**Clasificación evento por evento (etiquetas conocidas del conjunto sintético)**")
            st.dataframe(localize_frame(visible), use_container_width=True, hide_index=True, height=360)
            st.caption("Estos aciertos y errores corresponden al conjunto sintético etiquetado. No equivalen a una prueba de ataques reales ni a una confirmación de vulnerabilidades en una red doméstica.")
        except Exception as exc:
            st.error(f"No se pudieron mostrar los resultados de esta evaluación: {exc}")

    st.divider()
    st.markdown("### Estado de tareas")
    live_job_panel()
    st.caption("Cuando una tarea larga termine, actualiza la página para cargar los nuevos resultados detallados de esa ejecución.")


def view_preparar() -> None:
    st.markdown("### Herramientas instaladas")
    st.write("El lanzador `iniciar_agente.bat` prepara Python 3.13 si falta y descarga desde los sitios oficiales Wireshark/TShark (con Npcap) y Eclipse Mosquitto. Después crea el entorno virtual e instala Streamlit y las dependencias. La primera instalación requiere Internet y puede solicitar permisos de administrador.")
    python_status = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    wireshark_status = "Detectado" if find_tshark() else "No instalado"
    mosquitto_status = "Detectado" if find_mosquitto() else "No instalado"
    npcap_status = "Detectado" if find_npcap() else "No detectado"
    tool_cols = st.columns(4)
    tool_cols[0].metric("Python", python_status)
    tool_cols[1].metric("TShark / Wireshark", wireshark_status)
    tool_cols[2].metric("Mosquitto", mosquitto_status)
    tool_cols[3].metric("Controlador Npcap", npcap_status)
    if not (find_tshark() and find_mosquitto()):
        st.warning("Falta alguna herramienta externa. Cierra la aplicación y ejecuta `iniciar_agente.bat`; el asistente descargará lo que falte y abrirá los instaladores oficiales.")
        if st.button("Abrir asistente de instalación", key="launch_external_setup", use_container_width=True):
            setup_script = ROOT / "scripts" / "preparar_herramientas_windows.ps1"
            if not setup_script.is_file():
                st.error("No se encontró scripts/preparar_herramientas_windows.ps1. Instala el paquete de actualización completo.")
            else:
                try:
                    flags = getattr(subprocess, "CREATE_NEW_CONSOLE", 0) if os.name == "nt" else 0
                    subprocess.Popen(
                        ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(setup_script)],
                        cwd=ROOT, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL, shell=False, creationflags=flags,
                    )
                    st.info("Se abrió el asistente en otra ventana. Sigue el instalador de Wireshark y asegúrate de instalar Npcap; después reinicia la aplicación.")
                except OSError as exc:
                    st.error(f"No se pudo abrir el asistente: {exc}")
    elif not find_npcap():
        st.warning("Wireshark/TShark está disponible, pero no se detectó Npcap. Podrás abrir capturas guardadas, pero la captura en vivo puede no funcionar. Vuelve a ejecutar el asistente e instala Npcap.")
    else:
        st.success("Las herramientas necesarias están detectadas. El broker se iniciará cuando una prueba guiada lo necesite.")
    st.caption("El instalador no crea reglas de cortafuegos ni expone servicios en la red. Npcap es un controlador de captura y requiere aprobación de Windows.")
    st.divider()
    st.markdown("### Puertos del laboratorio")
    st.write("El agente usa tres puertos definidos por su diseño experimental: 1883 (OPEN), 1884 (AUTH) y 8883 (TLS). Se comprueba si están libres antes de iniciar Mosquitto. No se cambian por números aleatorios porque el extractor y las reglas originales identifican estos perfiles por esos puertos.")
    port_rows = []
    for lab_port, lab_profile in ((1883, "OPEN"), (1884, "AUTH"), (8883, "TLS")):
        owner = port_listener_info(lab_port)
        is_free = port_is_bindable(lab_port)
        broker_state = read_json(BROKER_STATE, {}) or {}
        app_broker = (
            int(broker_state.get("port", -1)) == int(lab_port)
            and owned_broker_process(broker_state)
        )
        if is_free:
            state_label, process_label = "Libre", "—"
        elif app_broker:
            state_label, process_label = "Broker del laboratorio", "Mosquitto iniciado por la interfaz"
        else:
            state_label = "Ocupado"
            process_label = str((owner or {}).get("name", "proceso no identificado"))
            if owner and owner.get("pid"):
                process_label += f" · PID {owner['pid']}"
        port_rows.append({"Perfil": lab_profile, "Puerto TCP local": lab_port, "Estado": state_label, "Proceso": process_label})
    st.dataframe(pd.DataFrame(port_rows), use_container_width=True, hide_index=True)
    if any(row["Estado"] == "Ocupado" for row in port_rows):
        st.warning("Uno o más puertos están ocupados. No finalizaré procesos de otros programas ni reutilizaré esos listeners como si fueran el broker del laboratorio.")
        mosquitto_conflicts = []
        for lab_port in (1883, 1884, 8883):
            owner = port_listener_info(lab_port)
            if owner and is_mosquitto_executable(owner.get("name"), owner.get("exe")):
                mosquitto_conflicts.append((lab_port, owner))
        if mosquitto_conflicts:
            ports_text = ", ".join(str(lab_port) for lab_port, _owner in mosquitto_conflicts)
            st.error(f"Mosquitto está ocupando estos puertos: {ports_text}. Puedes liberar cada puerto con confirmación y autorización de Windows.")
            for lab_port, owner in mosquitto_conflicts:
                render_mosquitto_release_control(lab_port, owner, "tutorial")
    st.caption("Los listeners se configuran en 127.0.0.1. No hace falta abrir reglas de entrada en Windows Firewall para las pruebas hechas en este mismo PC.")

    st.divider()
    st.markdown("### Broker MQTT local")
    st.write("El broker es el programa que recibe los mensajes MQTT de los clientes. La interfaz inicia y detiene una instancia propia de Mosquitto con los archivos de configuración de este laboratorio. Si otro Mosquitto ocupa el puerto, puedes autorizar desde aquí la detención exclusiva de ese proceso; los demás programas nunca se finalizan automáticamente.")
    broker_configs = [
        ROOT / "broker" / "mosquitto-local-insecure.conf",
        ROOT / "broker" / "mosquitto-local-auth.conf",
        ROOT / "broker" / "mosquitto-local-tls.conf",
    ]
    if not all(path.is_file() for path in broker_configs):
        st.warning("Aún no están las configuraciones Mosquitto de laboratorio. Sin ellas, la interfaz no puede iniciar el broker.")
        setup_artifacts = broker_configs + [ROOT / "certs" / "ca.crt", ROOT / "certs" / "ca.key"]
        if not any(path.exists() for path in setup_artifacts):
            if st.button("Preparar configuraciones y certificados del laboratorio", disabled=job_is_running(), use_container_width=True):
                try:
                    job_id = launch_job("setup-broker", ["--root", str(ROOT)], "Preparar brokers MQTT locales", output_dir=ROOT / "broker")
                    st.success(f"Preparación iniciada · tarea {job_id}. Espera a que termine antes de iniciar el broker.")
                except Exception as exc:
                    st.error(str(exc))
        else:
            st.caption("Se detectaron archivos de configuración o certificados parciales. No los regenero automáticamente para no reemplazar claves que ya puedas estar usando; revisa la carpeta `broker/` y `certs/`.")
        st.code("python -m wifi_mqtt_agent setup-broker", language="powershell")
    if not find_mosquitto():
        st.warning(r"No se encontró Mosquitto. Instala Eclipse Mosquitto para Windows y comprueba que `mosquitto.exe` esté en PATH o en `C:\Program Files\mosquitto\`.")
    port_choice = st.selectbox("Puerto del broker local", [1883, 1884, 8883], format_func=lambda p: {1883: "1883 · OPEN (sin cifrado ni usuario)", 1884: "1884 · AUTH (usuario, sin TLS)", 8883: "8883 · TLS (usuario y canal cifrado)"}[p])
    available, origin = broker_status(port_choice)
    if available:
        st.success(f"Puerto {port_choice} disponible · {origin}.")
    else:
        st.info(f"Puerto {port_choice} apagado.")
    start_col, stop_col = st.columns(2)
    with start_col:
        if st.button("Iniciar broker seleccionado", disabled=job_is_running() or available, use_container_width=True):
            try:
                result = start_local_broker(port_choice)
                st.success(result["message"])
                st.rerun()
            except Exception as exc:
                st.error(str(exc))
    with stop_col:
        if st.button("Detener broker iniciado aquí", disabled=not bool(owned_broker_process()), use_container_width=True):
            try:
                st.success(stop_local_broker())
                st.rerun()
            except Exception as exc:
                st.error(str(exc))
    st.markdown("**Para habilitar AUTH/TLS por primera vez**")
    st.write("Los perfiles 1884 y 8883 necesitan un archivo de contraseñas Mosquitto con el usuario `iot_lab`. Después de instalar Mosquitto y generar las configuraciones, ejecuta una vez en PowerShell:")
    st.code(r'& "C:\Program Files\mosquitto\mosquitto_passwd.exe" -c ".\broker\passwords.txt" iot_lab', language="powershell")
    st.caption("La herramienta pedirá la contraseña sin mostrarla. En la prueba guiada usa el mismo usuario y contraseña. No guardes la contraseña en el proyecto ni la compartas.")
    st.markdown("**Dónde se guardan los registros del broker**")
    st.caption(f"`{LOG_DIR}` · los registros ayudan a diagnosticar errores de inicio, autenticación o certificados.")

    st.divider()
    st.markdown("### Estado de la tarea")
    live_job_panel()

if section == "Prueba rápida":
    page_header("Empieza aquí", "Prueba rápida",
                "Elige un perfil. El agente arranca el broker, captura el tráfico, envía los mensajes y analiza el resultado solo.")
    st.markdown(
        "1. Prueba **OPEN** y mira el hallazgo crítico.  \n"
        "2. Prueba **AUTH**: hay contraseña, pero sigue viajando sin cifrar.  \n"
        "3. Prueba **TLS** y compara: el contenido ya no se puede leer."
    )
    ctl1, ctl2 = st.columns(2)
    quick_interval = ctl1.number_input("Intervalo entre mensajes (ms)", min_value=10, max_value=5000, value=500, step=10,
                                       help="Tiempo que espera el publicador entre un mensaje y el siguiente. 500 ms es el valor normal.")
    quick_count = ctl2.number_input("Cantidad de mensajes", min_value=5, max_value=200, value=20, step=5,
                                    help="Mensajes que se publican durante la prueba.")
    st.caption(quick_expectation(int(quick_count), int(quick_interval)))
    columns = st.columns(3)
    busy = job_is_running()
    for column, (profile, info) in zip(columns, QUICK_PROFILES.items()):
        with column:
            with st.container(border=True):
                st.markdown(f"### {profile}")
                st.markdown(f"**{info['title']}** · puerto {info['port']}")
                st.caption(info["text"])
                if st.button(f"Probar {profile}", key=f"quick_{profile}", use_container_width=True, disabled=busy):
                    try:
                        start_quick_test(profile, int(quick_count), int(quick_interval))
                        st.rerun()
                    except subprocess.CalledProcessError as exc:
                        st.error(f"No se pudo preparar el laboratorio: {exc.stderr or exc}")
                    except Exception as exc:
                        st.error(str(exc))
    for step in st.session_state.get("quick_steps", []):
        st.caption("✓ " + step)
    quick_console()
    with st.expander("Ejecutarlo desde una terminal"):
        st.markdown("Los mismos comandos que aparecen en la consola se pueden escribir a mano en PowerShell, "
                    "desde la carpeta del proyecto:")
        st.code(".venv\\Scripts\\activate\n"
                "$env:PYTHONPATH = \"src\"\n"
                "python -m wifi_mqtt_agent capture --list-interfaces\n"
                "python -m wifi_mqtt_agent record-session --interface N --port 1883 --count 40 --interval 0.05\n"
                "python -m wifi_mqtt_agent analyze --raw-dir data\\raw\\sessions", language="powershell")
        st.caption(f"Para AUTH y TLS el usuario es {LAB_USER} y la contraseña de laboratorio es «{LAB_PASSWORD}».")

elif section == "Dispositivo externo":
    page_header("Red real", "Prueba con un dispositivo externo",
                "Un celular u otro equipo de la casa publica mensajes MQTT por la red y el agente los captura y analiza.")
    addresses = lan_addresses()
    if not addresses:
        st.error("Este PC no tiene una dirección en una red local. Conéctalo al Wi-Fi o al cable de la casa.")
    else:
        st.markdown("### 1. Abre el broker para la red")
        st.caption("El broker escucha en el puerto 1883 sin contraseña, como un dispositivo IoT mal configurado. "
                   "Windows pedirá permiso para abrir ese puerto solo a equipos de tu misma red.")
        b1, b2 = st.columns(2)
        if b1.button("Abrir broker y puerto 1883", use_container_width=True, disabled=job_is_running()):
            try:
                if owned_broker_process(read_json(BROKER_STATE, {}) or {}) is not None:
                    stop_local_broker()
                started = start_local_broker(1883, lan=True)
                opened = open_firewall()
                st.success("Broker abierto para la red." + ("" if opened else " No se confirmó el permiso del firewall."))
            except Exception as exc:
                st.error(str(exc))
        if b2.button("Cerrar broker y puerto", use_container_width=True):
            try:
                st.info(stop_local_broker())
            except RuntimeError:
                # No había broker de esta interfaz: no es un fallo, solo se avisa.
                st.info("No había un broker abierto por esta interfaz.")
            if close_firewall():
                st.success("Regla del firewall eliminada.")
            else:
                st.warning("No se confirmó que la regla del firewall se haya eliminado. Revisa el Firewall de Windows.")

        st.markdown("### 2. Configura el celular")
        ips = ", ".join(f"**{ip}** ({name})" for name, ip in addresses)
        st.markdown(
            f"Conecta el celular al mismo Wi-Fi de la casa e instala una app MQTT como **IoT MQTT Panel** o **MQTT Dash**. "
            f"Crea una conexión con estos datos:\n\n"
            f"- Servidor: la IP de este PC: {ips}\n"
            f"- Puerto: **1883**\n"
            f"- Usuario y contraseña: vacíos\n"
            f"- Tópico para publicar: **lab/celular**\n\n"
            "Agrega un botón o un texto que publique en ese tópico. Comprueba que la app se conecte y luego desconéctala hasta el paso 3."
        )

        st.markdown("**Actividad del broker en vivo**")
        st.caption("Aquí aparece el celular cuando se conecta y cada mensaje que publica.")
        lan_broker_activity()

        st.markdown("### 3. Captura mientras publicas")
        interfaces = [item for item in list_tshark_interfaces() if not is_loopback_interface_name(item[1])]
        if not interfaces:
            st.error("TShark no muestra interfaces de red. Revisa que Wireshark y Npcap estén instalados.")
        else:
            names = [name.casefold() for name, _ip in addresses]
            default = next((i for i, item in enumerate(interfaces)
                            if any(f"({n})" in item[1].casefold() for n in names)), 0)
            chosen = st.selectbox("Tarjeta de red por la que llega el celular", interfaces, index=default,
                                  format_func=lambda item: item[1])
            c1, c2 = st.columns(2)
            seconds = c1.slider("Duración de la captura (s)", 15, 120, 30, 5)
            all_traffic = c2.toggle("Captura libre", value=False,
                                    help="Guarda todo el tráfico de la tarjeta, no solo MQTT. El agente analiza igual "
                                         "solo la parte MQTT, pero el archivo completo se puede abrir en Wireshark.")
            st.info("**Importante:** desconecta la app antes de iniciar. Cuando la captura empiece, conéctala y "
                    "luego publica varias veces, con unos segundos entre mensajes. El agente necesita ver el "
                    "momento de la conexión para saber si se hizo sin usuario ni contraseña.")
            if st.button("Iniciar captura y análisis", type="primary", disabled=job_is_running()):
                try:
                    start_lan_test(chosen, int(seconds), all_traffic)
                    st.rerun()
                except Exception as exc:
                    st.error(str(exc))
        quick_console("lan-test")
        st.warning("Al terminar, presiona «Cerrar broker y puerto»: mientras esté abierto, cualquier equipo de tu red "
                   "puede conectarse sin contraseña.")

elif section == "Resultados del proyecto":
    page_header("Resumen", "Resultados del proyecto",
                "Los resultados finales del agente, los mismos que se reportan en el documento.")
    out_dir = ROOT / "results" / "agent"
    findings = read_findings(out_dir)

    st.markdown("### 1. Hallazgos sobre las capturas reales")
    if findings.empty:
        st.info("No se encontraron los hallazgos del análisis de referencia.")
    else:
        labels = {"CRITICA": "Crítica", "ALTA": "Alta", "MEDIA": "Media", "BAJA": "Baja", "INFO": "Informativa"}
        counts = findings["severity"].value_counts()
        cols = st.columns(5)
        for col, key in zip(cols, ["CRITICA", "ALTA", "MEDIA", "BAJA", "INFO"]):
            icon = SEVERITY_STYLE.get(key, ("⚪", ""))[0]
            col.metric(f"{icon} {labels[key]}", int(counts.get(key, 0)))
        st.caption(f"{len(findings)} hallazgos en total sobre las capturas OPEN, AUTH y TLS del laboratorio.")
        st.markdown("**Qué significa cada tipo de hallazgo**")
        grouped = findings.groupby(["severity", "title"], sort=False).agg(
            cantidad=("title", "size"), explicacion=("explanation", "first"),
            recomendacion=("recommendation", "first")).reset_index()
        order = {key: i for i, key in enumerate(["CRITICA", "ALTA", "MEDIA", "BAJA", "INFO"])}
        grouped = grouped.sort_values(by="severity", key=lambda col: col.map(order))
        for _, row in grouped.iterrows():
            icon, label = SEVERITY_STYLE.get(row["severity"], ("⚪", row["severity"]))
            with st.expander(f"{icon} {label} · {row['title']} ({row['cantidad']})"):
                st.write(str(row["explicacion"]))
                st.caption(f"Recomendación: {row['recomendacion']}")

    st.markdown("### 2. Reglas frente a Isolation Forest")
    st.caption("Evaluación sobre 240 eventos sintéticos de prueba.")
    synthetic = read_json(ROOT / "results" / "metrics.json", []) or []
    if synthetic:
        table = pd.DataFrame([{
            "Detector": item["detector"],
            "Precisión %": round(item["precision_pct"], 1),
            "Exhaustividad %": round(item["recall_pct"], 1),
            "F1 %": round(item["f1_pct"], 1),
            "Falsos positivos": item["fp"],
            "Falsos negativos": item["fn"],
        } for item in synthetic])
        st.dataframe(table, use_container_width=True, hide_index=True)
        st.caption("El sistema híbrido combina ambos: baja los falsos negativos de 13 a 2.")
    matrices = [ROOT / "results" / name for name in ("matriz_reglas.png", "matriz_isolation_forest.png", "matriz_hibrido.png")]
    if all(path.is_file() for path in matrices):
        for col, path, title in zip(st.columns(3), matrices, ["Solo reglas", "Solo Isolation Forest", "Híbrido"]):
            col.image(str(path), caption=title, use_container_width=True)

    st.markdown("### 3. Isolation Forest por conexión")
    flow = read_json(ROOT / "results" / "flow_anomaly_local" / "flow_anomaly_local_metrics.json", {}) or {}
    loso = flow.get("loso_session_level", {})
    if loso:
        a, b, c = st.columns(3)
        a.metric("Sesiones normales", flow.get("benign_sessions", "—"))
        b.metric("Anomalías detectadas", f"{loso.get('A1_detected', 0) + loso.get('A2_detected', 0)} de {loso.get('A1_total', 0) + loso.get('A2_total', 0)}")
        c.metric("Falsos positivos", loso.get("benign_false_positives", "—"))
        st.caption("A1: publicación a alta frecuencia. A2: conexiones cortas y repetidas. Validación dejando una sesión fuera.")

    st.markdown("### 4. Descargas")
    report = out_dir / "agent_report.md"
    d1, d2 = st.columns(2)
    if report.is_file():
        d1.download_button("Informe completo del agente", report.read_bytes(), file_name="informe_agente.md",
                           mime="text/markdown", use_container_width=True)
    findings_csv = out_dir / "agent_findings.csv"
    if findings_csv.is_file():
        d2.download_button("Tabla de hallazgos (CSV)", findings_csv.read_bytes(), file_name="hallazgos.csv",
                           mime="text/csv", use_container_width=True)


elif section == "Preparar el laboratorio":
    page_header("Antes de empezar", "Preparar el laboratorio",
                "Comprueba las herramientas, los puertos libres y arranca o detén el broker MQTT local.")
    view_preparar()

elif section == "Capturar y analizar":
    page_header("Paso a paso", "Capturar y analizar",
                "Reúne los datos de este PC, captura o importa tráfico, ejecuta el agente y revisa sus hallazgos.")
    pasos = {
        "1 · Datos de este PC": view_datos_pc,
        "2 · Captura": view_captura,
        "3 · Análisis": view_analisis,
        "4 · Hallazgos": view_hallazgos,
        "Ayuda": view_ayuda,
    }
    paso = st.radio("Paso", list(pasos), horizontal=True, label_visibility="collapsed", key="paso_capturar")
    pasos[paso]()

elif section == "Evaluar los modelos":
    page_header("Evaluación", "Evaluar los modelos",
                "Mide cómo se comportan las reglas y el Isolation Forest con datos ya etiquetados. No analiza tu red.")
    modelos = {
        "Isolation Forest por conexión": view_flow,
        "Conjunto sintético": view_sintetico,
    }
    modelo = st.radio("Evaluación", list(modelos), horizontal=True, label_visibility="collapsed", key="paso_modelos")
    modelos[modelo]()

elif section == "Archivos e informes":
    page_header("Resultados guardados", "Archivos e informes",
                "Abre y descarga informes, métricas, tablas y gráficos de todas las ejecuciones.")

    results_root = ROOT / "results"
    report_files = [p for p in results_root.rglob("*") if p.is_file() and p.suffix.lower() in {".md", ".json", ".csv", ".png", ".txt", ".log"}]
    report_files.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    if not report_files:
        st.info("La carpeta results/ todavía no contiene archivos compatibles.")
    else:
        table_rows = [{"Archivo": str(p.relative_to(ROOT)), "Tipo": p.suffix.lower(), "Tamaño (KiB)": round(p.stat().st_size / 1024, 1), "Modificado": datetime.fromtimestamp(p.stat().st_mtime).astimezone().strftime("%Y-%m-%d %H:%M:%S")} for p in report_files[:500]]
        st.dataframe(localize_frame(pd.DataFrame(table_rows)), use_container_width=True, hide_index=True, height=260)
        st.caption(f"{len(report_files)} archivo(s) disponibles · se muestran hasta 500 en el índice")
        chosen = st.selectbox("Seleccionar archivo para abrir", report_files, format_func=lambda p: str(p.relative_to(ROOT)))
        try:
            payload = chosen.read_bytes()
            st.markdown(f"### {chosen.name}")
            if chosen.suffix.lower() == ".md":
                st.markdown(payload.decode("utf-8", errors="replace"))
                mime = "text/markdown"
            elif chosen.suffix.lower() == ".json":
                text = payload.decode("utf-8", errors="replace")
                parsed = json.loads(text)
                st.json(parsed)
                mime = "application/json"
            elif chosen.suffix.lower() == ".csv":
                frame = pd.read_csv(chosen, encoding="utf-8-sig")
                st.dataframe(localize_frame(frame), use_container_width=True, hide_index=True)
                mime = "text/csv"
            elif chosen.suffix.lower() == ".png":
                st.image(payload, use_container_width=True)
                mime = "image/png"
            else:
                st.code(payload.decode("utf-8", errors="replace"), language="text")
                mime = "text/plain"
            st.download_button("Descargar archivo seleccionado", data=payload, file_name=chosen.name, mime=mime, use_container_width=False)
        except Exception as exc:
            st.error(f"No se pudo previsualizar el archivo: {exc}")
    st.divider()
    st.markdown("### Historial de ejecuciones")
    history = read_json(HISTORY_FILE, []) or []
    if history:
        st.dataframe(localized_history_frame(history, 30), use_container_width=True, hide_index=True)
    else:
        st.caption("Todavía no hay ejecuciones registradas desde la interfaz.")
