"""Extracción reproducible de características desde capturas PCAP/PCAPNG.

El módulo extrae metadatos de paquetes TCP/MQTT/TLS con TShark y construye
ventanas temporales por flujo TCP. No asigna etiquetas de ataque: la etiqueta
requiere correlacionar la captura con el escenario experimental ejecutado.
"""

from __future__ import annotations

import csv
import io
import json
import math
import re
import shutil
import subprocess
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Mapping, Any

import pandas as pd

from .capture import find_tshark

MQTT_TYPE_NAMES = {
    1: "CONNECT",
    2: "CONNACK",
    3: "PUBLISH",
    4: "PUBACK",
    5: "PUBREC",
    6: "PUBREL",
    7: "PUBCOMP",
    8: "SUBSCRIBE",
    9: "SUBACK",
    10: "UNSUBSCRIBE",
    11: "UNSUBACK",
    12: "PINGREQ",
    13: "PINGRESP",
    14: "DISCONNECT",
    15: "AUTH",
}

DECODE_AS_ARGUMENTS = [
    # MQTT on its default port and the laboratory alternate-auth port.
    "tcp.port==1883,mqtt",
    "tcp.port==1884,mqtt",
    # TLS on the conventional MQTT-over-TLS laboratory port.
    "tcp.port==8883,tls",
]

TSHARK_FIELDS = [
    "frame.number",
    "frame.time_epoch",
    "frame.time_relative",
    "frame.len",
    "ip.src",
    "ipv6.src",
    "ip.dst",
    "ipv6.dst",
    "tcp.srcport",
    "tcp.dstport",
    "tcp.stream",
    "tcp.len",
    "tcp.payload",
    "mqtt.msgtype",
    "mqtt.topic",
    "mqtt.qos",
    "mqtt.msgid",
    "mqtt.len",
    "tls.record.content_type",
    "tls.handshake.type",
]

PACKET_COLUMNS = [
    "frame_number",
    "timestamp_utc",
    "relative_time_s",
    "source_ip",
    "source_port",
    "destination_ip",
    "destination_port",
    "tcp_stream",
    "frame_bytes",
    "tcp_payload_bytes",
    "mqtt_message_type",
    "mqtt_type_code",
    "mqtt_topic",
    "mqtt_qos",
    "mqtt_message_id",
    "mqtt_remaining_length",
    "tls_record_content_type",
    "tls_handshake_type",
    "tls_record_count",
    "tls_application_data_record_count",
    "tls_application_data_record_bytes",
    "tls_record_version",
    "tls_parse_source",
]

WINDOW_COLUMNS = [
    "capture_file",
    "tcp_stream",
    "window_index",
    "window_start_utc",
    "window_seconds",
    "endpoint_a",
    "endpoint_b",
    "broker_port",
    "is_tls_listener_port",
    "tcp_packet_count",
    "frame_bytes_sum",
    "tcp_payload_bytes_sum",
    "avg_tcp_payload_bytes",
    "mqtt_decoded_packet_count",
    "mqtt_connect_count",
    "mqtt_connack_count",
    "mqtt_publish_count",
    "mqtt_puback_count",
    "mqtt_subscribe_count",
    "mqtt_suback_count",
    "mqtt_unsubscribe_count",
    "mqtt_disconnect_count",
    "mqtt_other_count",
    "mqtt_qos0_publish_count",
    "mqtt_qos1_publish_count",
    "mqtt_qos2_publish_count",
    "mqtt_unique_topics_count",
    "avg_mqtt_remaining_length",
    "publish_rate_per_minute",
    "puback_publish_ratio",
    "tls_record_packet_count",
    "tls_handshake_packet_count",
    "tls_application_data_record_count",
    "tls_application_data_record_bytes",
    "tls_observed",
    "label_suspicious",
    "label_status",
]


def _first(*values: Any) -> str:
    for value in values:
        if value is not None and str(value).strip() not in {"", "-"}:
            return str(value).strip()
    return ""


def _number(value: Any, cast: type = float) -> int | float | None:
    if value is None or str(value).strip() in {"", "-"}:
        return None
    try:
        parsed = float(str(value).strip())
    except (TypeError, ValueError):
        return None
    if not math.isfinite(parsed):
        return None
    if cast is int:
        return int(parsed)
    return parsed


def _mqtt_type(raw: Any) -> tuple[str, int | None]:
    value = _first(raw)
    if not value:
        return "", None
    upper = value.upper()
    if upper in MQTT_TYPE_NAMES.values():
        code = next((number for number, name in MQTT_TYPE_NAMES.items() if name == upper), None)
        return upper, code
    match = re.search(r"\b(\d{1,2})\b", value)
    if match:
        code = int(match.group(1))
        return MQTT_TYPE_NAMES.get(code, "UNKNOWN"), code
    return upper, None


def _iso_utc(epoch: int | float | None) -> str:
    if epoch is None:
        return ""
    return datetime.fromtimestamp(float(epoch), tz=timezone.utc).isoformat()



def _parse_tshark_hex_payload(value: Any) -> bytes:
    """Convert TShark's tcp.payload representation (colon-separated hex) to bytes."""
    raw = _first(value)
    if not raw:
        return b""
    # TShark normally emits 00:01:02. Accept whitespace and optional 0x too.
    compact = raw.replace(":", "").replace(" ", "").replace("\t", "")
    if compact.lower().startswith("0x"):
        compact = compact[2:]
    if len(compact) % 2:
        return b""
    try:
        return bytes.fromhex(compact)
    except ValueError:
        return b""


def _parse_complete_tls_records(payload: bytes) -> list[dict[str, int]]:
    """Parse complete TLS record headers contained in one TCP payload.

    This fallback intentionally does not decrypt TLS or attempt TCP stream
    reassembly. It accepts only complete records with plausible TLS content
    types, record-layer version bytes and lengths. Segments that contain only
    a partial record are left for TShark's normal dissector.
    """
    allowed_types = {20, 21, 22, 23, 24}
    records: list[dict[str, int]] = []
    offset = 0
    while len(payload) - offset >= 5:
        content_type = payload[offset]
        version_major = payload[offset + 1]
        version_minor = payload[offset + 2]
        record_length = int.from_bytes(payload[offset + 3:offset + 5], "big")
        if content_type not in allowed_types or version_major != 3 or version_minor > 4:
            break
        # TLSPlaintext fragments are limited to 2^14; allow protocol overhead.
        if record_length > 18432:
            break
        end = offset + 5 + record_length
        if end > len(payload):
            break
        records.append({
            "content_type": content_type,
            "length": record_length,
            "version": (version_major << 8) | version_minor,
        })
        offset = end
    return records

def _normalise_tshark_rows(rows: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Convert TShark field dictionaries to a stable, documented schema."""
    raw_rows = list(rows)
    first_epoch = None
    for row in raw_rows:
        first_epoch = _number(row.get("frame.time_epoch"))
        if first_epoch is not None:
            break

    normalised: list[dict[str, Any]] = []
    for row in raw_rows:
        epoch = _number(row.get("frame.time_epoch"))
        rel = _number(row.get("frame.time_relative"))
        if rel is None and epoch is not None and first_epoch is not None:
            rel = float(epoch) - float(first_epoch)
        message_name, message_code = _mqtt_type(row.get("mqtt.msgtype"))
        source_port = _number(row.get("tcp.srcport"), int)
        destination_port = _number(row.get("tcp.dstport"), int)
        tshark_tls_type = _first(row.get("tls.record.content_type"))
        tshark_handshake_type = _first(row.get("tls.handshake.type"))
        raw_payload = _parse_tshark_hex_payload(row.get("tcp.payload"))
        is_tls_listener_flow = source_port == 8883 or destination_port == 8883
        raw_tls_records = _parse_complete_tls_records(raw_payload) if is_tls_listener_flow else []

        # Prefer the explicit record headers found in the TCP payload for 8883.
        # TShark 4.6 can expose the handshake fields yet leave content_type
        # empty for subsequent encrypted records in this loopback capture.
        if raw_tls_records:
            types = [str(record["content_type"]) for record in raw_tls_records]
            tls_content_type = ",".join(types)
            tls_record_count = len(raw_tls_records)
            tls_app_count = sum(record["content_type"] == 23 for record in raw_tls_records)
            tls_app_bytes = sum(record["length"] for record in raw_tls_records if record["content_type"] == 23)
            versions = sorted({record["version"] for record in raw_tls_records})
            tls_record_version = ",".join(f"0x{version:04x}" for version in versions)
            parse_source = "tshark+raw_header" if tshark_tls_type else "raw_tls_record_header"
        else:
            tls_content_type = tshark_tls_type
            tshark_types = [item.strip() for item in tshark_tls_type.split(",") if item.strip()]
            tls_record_count = len(tshark_types)
            tls_app_count = sum(item == "23" for item in tshark_types)
            tls_app_bytes = 0
            tls_record_version = ""
            parse_source = "tshark" if tshark_tls_type or tshark_handshake_type else ""

        normalised.append(
            {
                "frame_number": _number(row.get("frame.number"), int),
                "timestamp_utc": _iso_utc(epoch),
                "relative_time_s": rel,
                "source_ip": _first(row.get("ip.src"), row.get("ipv6.src")),
                "source_port": source_port,
                "destination_ip": _first(row.get("ip.dst"), row.get("ipv6.dst")),
                "destination_port": destination_port,
                "tcp_stream": _first(row.get("tcp.stream")),
                "frame_bytes": _number(row.get("frame.len"), int),
                "tcp_payload_bytes": _number(row.get("tcp.len"), int),
                "mqtt_message_type": message_name,
                "mqtt_type_code": message_code,
                "mqtt_topic": _first(row.get("mqtt.topic")),
                "mqtt_qos": _number(row.get("mqtt.qos"), int),
                "mqtt_message_id": _number(row.get("mqtt.msgid"), int),
                "mqtt_remaining_length": _number(row.get("mqtt.len"), int),
                "tls_record_content_type": tls_content_type,
                "tls_handshake_type": tshark_handshake_type,
                "tls_record_count": tls_record_count,
                "tls_application_data_record_count": tls_app_count,
                "tls_application_data_record_bytes": tls_app_bytes,
                "tls_record_version": tls_record_version,
                "tls_parse_source": parse_source,
            }
        )
    return normalised


def _tshark_version(executable: str) -> str:
    completed = subprocess.run([executable, "--version"], capture_output=True, text=True, check=True)
    return (completed.stdout or completed.stderr).splitlines()[0].strip()


def extract_packet_rows(
    input_path: str | Path,
    tshark_path: str | None = None,
) -> tuple[list[dict[str, Any]], str]:
    """Read TCP packets for the lab ports and return normalized packet rows."""
    source = Path(input_path).resolve()
    if not source.is_file():
        raise FileNotFoundError(f"No existe la captura: {source}")
    executable = find_tshark(tshark_path)
    command = [
        executable,
        "-r", str(source),
    ]
    # TShark does not automatically decode MQTT on non-standard TCP ports.
    # Explicit decode-as rules keep 1884 (MQTT with authentication) visible,
    # while 8883 is decoded as TLS (MQTT payload remains encrypted).
    for decode_rule in DECODE_AS_ARGUMENTS:
        command.extend(["-d", decode_rule])
    command.extend([
        "-Y", "tcp.port == 1883 || tcp.port == 1884 || tcp.port == 8883",
        "-T", "fields",
        "-E", "header=y",
        "-E", "separator=,",
        "-E", "quote=d",
        "-E", "escape=y",
        "-E", "occurrence=f",
    ])
    for field in TSHARK_FIELDS:
        command.extend(["-e", field])

    completed = subprocess.run(command, capture_output=True, text=True, check=True)
    if not completed.stdout.strip():
        raise ValueError("TShark no encontró paquetes TCP en los puertos 1883, 1884 o 8883")

    parsed_rows = list(csv.DictReader(io.StringIO(completed.stdout)))
    packets = _normalise_tshark_rows(parsed_rows)
    packets = [packet for packet in packets if packet["frame_number"] is not None]
    if not packets:
        raise ValueError("La captura no contiene paquetes interpretables en los puertos del laboratorio")
    return packets, _tshark_version(executable)


def _flow_key(packet: Mapping[str, Any]) -> str:
    stream = str(packet.get("tcp_stream") or "").strip()
    if stream:
        return stream
    endpoint_1 = f"{packet.get('source_ip', '')}:{packet.get('source_port', '')}"
    endpoint_2 = f"{packet.get('destination_ip', '')}:{packet.get('destination_port', '')}"
    return "fallback:" + "|".join(sorted([endpoint_1, endpoint_2]))


def _endpoint_pair(group: pd.DataFrame) -> tuple[str, str]:
    endpoints: set[str] = set()
    for row in group.itertuples(index=False):
        if pd.notna(row.source_ip) and str(row.source_ip).strip() and pd.notna(row.source_port):
            endpoints.add(f"{row.source_ip}:{int(row.source_port)}")
        if pd.notna(row.destination_ip) and str(row.destination_ip).strip() and pd.notna(row.destination_port):
            endpoints.add(f"{row.destination_ip}:{int(row.destination_port)}")
    ordered = sorted(endpoints)
    return (ordered[0] if ordered else "", ordered[1] if len(ordered) > 1 else "")


def build_time_windows(
    packets: pd.DataFrame | list[dict[str, Any]],
    capture_file: str,
    window_seconds: int = 5,
) -> pd.DataFrame:
    """Aggregate packet metadata into fixed windows per bidirectional TCP flow.

    Labels deliberately remain empty. They must be assigned from the known
    test scenario, not inferred from the model or from an unusual packet.
    """
    if window_seconds < 1 or window_seconds > 300:
        raise ValueError("window_seconds debe estar entre 1 y 300")
    frame = packets.copy() if isinstance(packets, pd.DataFrame) else pd.DataFrame(packets)
    if frame.empty:
        return pd.DataFrame(columns=WINDOW_COLUMNS)

    required = {"relative_time_s", "source_port", "destination_port"}
    missing = required - set(frame.columns)
    if missing:
        raise ValueError(f"Faltan columnas necesarias para agregar ventanas: {sorted(missing)}")

    defaults: dict[str, Any] = {
        "tcp_stream": "",
        "source_ip": "",
        "destination_ip": "",
        "frame_bytes": 0,
        "tcp_payload_bytes": 0,
        "mqtt_message_type": "",
        "mqtt_qos": None,
        "mqtt_topic": "",
        "mqtt_remaining_length": None,
        "tls_record_content_type": "",
        "tls_handshake_type": "",
        "tls_record_count": 0,
        "tls_application_data_record_count": 0,
        "tls_application_data_record_bytes": 0,
        "timestamp_utc": "",
    }
    for column, default in defaults.items():
        if column not in frame.columns:
            frame[column] = default

    frame["relative_time_s"] = pd.to_numeric(frame["relative_time_s"], errors="coerce")
    frame["source_port"] = pd.to_numeric(frame["source_port"], errors="coerce")
    frame["destination_port"] = pd.to_numeric(frame["destination_port"], errors="coerce")
    frame = frame.dropna(subset=["relative_time_s", "source_port", "destination_port"]).copy()
    if frame.empty:
        return pd.DataFrame(columns=WINDOW_COLUMNS)

    frame["flow_key"] = frame.apply(_flow_key, axis=1)
    output: list[dict[str, Any]] = []

    message_types = {
        "CONNECT": "mqtt_connect_count",
        "CONNACK": "mqtt_connack_count",
        "PUBLISH": "mqtt_publish_count",
        "PUBACK": "mqtt_puback_count",
        "SUBSCRIBE": "mqtt_subscribe_count",
        "SUBACK": "mqtt_suback_count",
        "UNSUBSCRIBE": "mqtt_unsubscribe_count",
        "DISCONNECT": "mqtt_disconnect_count",
    }

    for flow_key, flow in frame.groupby("flow_key", sort=True):
        stream_times = pd.to_numeric(flow["relative_time_s"], errors="coerce")
        stream_start = float(stream_times.min())
        rel = stream_times - stream_start
        flow = flow.copy()
        flow["window_index"] = (rel // window_seconds).astype(int)

        endpoint_a, endpoint_b = _endpoint_pair(flow)
        ports = set(flow["source_port"].dropna().astype(int)) | set(flow["destination_port"].dropna().astype(int))
        broker_candidates = sorted(ports.intersection({1883, 1884, 8883}))
        broker_port = broker_candidates[0] if broker_candidates else None

        for window_index, group in flow.groupby("window_index", sort=True):
            types = group["mqtt_message_type"].fillna("").astype(str).str.upper()
            mqtt_mask = types.ne("")
            mqtt_group = group[mqtt_mask]
            topics = {str(topic) for topic in mqtt_group["mqtt_topic"].dropna() if str(topic).strip()}
            numeric_sizes = pd.to_numeric(mqtt_group["mqtt_remaining_length"], errors="coerce").dropna()
            tcp_payload = pd.to_numeric(group["tcp_payload_bytes"], errors="coerce").fillna(0)
            frame_sizes = pd.to_numeric(group["frame_bytes"], errors="coerce").fillna(0)
            window_start_epoch_row = group.sort_values("relative_time_s").iloc[0]

            counts = {column: int(types.eq(name).sum()) for name, column in message_types.items()}
            counts["mqtt_other_count"] = int((mqtt_mask & ~types.isin(message_types)).sum())
            qos = pd.to_numeric(mqtt_group.loc[types[mqtt_mask].eq("PUBLISH"), "mqtt_qos"], errors="coerce")
            publish_count = counts["mqtt_publish_count"]
            puback_count = counts["mqtt_puback_count"]
            qos0 = int(qos.eq(0).sum())
            qos1 = int(qos.eq(1).sum())
            qos2 = int(qos.eq(2).sum())
            tls_records = group["tls_record_content_type"].fillna("").astype(str).str.strip().ne("")
            tls_handshakes = group["tls_handshake_type"].fillna("").astype(str).str.strip().ne("")
            tls_app_records = pd.to_numeric(
                group["tls_application_data_record_count"], errors="coerce"
            ).fillna(0)
            tls_app_bytes = pd.to_numeric(
                group["tls_application_data_record_bytes"], errors="coerce"
            ).fillna(0)
            try:
                stamp = pd.to_datetime(window_start_epoch_row["timestamp_utc"], utc=True, errors="coerce")
                stamp_text = stamp.isoformat() if not pd.isna(stamp) else ""
            except (TypeError, ValueError):
                stamp_text = ""

            row = {
                "capture_file": Path(capture_file).name,
                "tcp_stream": str(flow_key),
                "window_index": int(window_index),
                "window_start_utc": stamp_text,
                "window_seconds": int(window_seconds),
                "endpoint_a": endpoint_a,
                "endpoint_b": endpoint_b,
                "broker_port": broker_port,
                "is_tls_listener_port": int(broker_port == 8883),
                "tcp_packet_count": int(len(group)),
                "frame_bytes_sum": int(frame_sizes.sum()),
                "tcp_payload_bytes_sum": int(tcp_payload.sum()),
                "avg_tcp_payload_bytes": float(tcp_payload.mean()) if len(tcp_payload) else 0.0,
                "mqtt_decoded_packet_count": int(mqtt_mask.sum()),
                **counts,
                "mqtt_qos0_publish_count": qos0,
                "mqtt_qos1_publish_count": qos1,
                "mqtt_qos2_publish_count": qos2,
                "mqtt_unique_topics_count": len(topics),
                "avg_mqtt_remaining_length": float(numeric_sizes.mean()) if len(numeric_sizes) else 0.0,
                "publish_rate_per_minute": float(publish_count * 60.0 / window_seconds),
                "puback_publish_ratio": float(puback_count / publish_count) if publish_count else 0.0,
                "tls_record_packet_count": int(tls_records.sum()),
                "tls_handshake_packet_count": int(tls_handshakes.sum()),
                "tls_application_data_record_count": int(tls_app_records.sum()),
                "tls_application_data_record_bytes": int(tls_app_bytes.sum()),
                "tls_observed": int(bool(tls_records.any() or tls_handshakes.any() or tls_app_records.sum())),
                "label_suspicious": "",
                "label_status": "unlabeled_requires_scenario_log",
            }
            output.append(row)

    result = pd.DataFrame(output, columns=WINDOW_COLUMNS)
    return result.sort_values(["tcp_stream", "window_index"]).reset_index(drop=True)


def extract_pcap(
    input_path: str | Path,
    output_dir: str | Path,
    window_seconds: int = 5,
    tshark_path: str | None = None,
) -> dict[str, Any]:
    """Extract packet-level CSV, flow-window CSV and a JSON manifest."""
    source = Path(input_path).resolve()
    out_dir = Path(output_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    if not source.is_file():
        raise FileNotFoundError(f"No existe la captura: {source}")

    packets, version = extract_packet_rows(source, tshark_path)
    packet_frame = pd.DataFrame(packets, columns=PACKET_COLUMNS)
    windows = build_time_windows(packet_frame, source.name, window_seconds)
    stem = source.stem
    packet_path = out_dir / f"{stem}.packets.csv"
    windows_path = out_dir / f"{stem}.windows.csv"
    manifest_path = out_dir / f"{stem}.manifest.json"

    packet_frame.to_csv(packet_path, index=False, encoding="utf-8-sig")
    windows.to_csv(windows_path, index=False, encoding="utf-8-sig")

    mqtt_counts = packet_frame["mqtt_message_type"].fillna("").value_counts().to_dict()
    tls_content_type_counts: Counter[str] = Counter()
    for value in packet_frame["tls_record_content_type"].fillna("").astype(str):
        for content_type in value.split(","):
            if content_type.strip():
                tls_content_type_counts[content_type.strip()] += 1
    manifest = {
        "input_file": str(source),
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "tshark_version": version,
        "filter": "tcp.port == 1883 || tcp.port == 1884 || tcp.port == 8883",
        "window_seconds": int(window_seconds),
        "packet_rows": int(len(packet_frame)),
        "mqtt_decoded_packet_rows": int(packet_frame["mqtt_message_type"].fillna("").astype(str).ne("").sum()),
        "window_rows": int(len(windows)),
        "mqtt_message_type_counts": {str(key): int(value) for key, value in mqtt_counts.items() if key},
        "tls_record_content_type_counts": {str(key): int(value) for key, value in sorted(tls_content_type_counts.items())},
        "tls_application_data_record_count": int(packet_frame["tls_application_data_record_count"].sum()),
        "tls_application_data_record_bytes": int(packet_frame["tls_application_data_record_bytes"].sum()),
        "tls_parser_note": "For TLS listener port 8883, complete TLS record headers are also parsed from tcp.payload when TShark omits tls.record.content_type. This identifies record type/length only; it does not decrypt application data.",
        "labels": "Not assigned. Correlate with the laboratory scenario log before supervised evaluation.",
        "interpretation_limit": "Packet metadata from a local capture. Not proof of exploitation, WPA3 behavior, or Mbed TLS CVE exposure.",
        "outputs": {
            "packets_csv": str(packet_path),
            "windows_csv": str(windows_path),
            "manifest_json": str(manifest_path),
        },
    }
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    return manifest
