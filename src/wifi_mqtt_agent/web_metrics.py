"""Métricas descriptivas de ejecuciones para la interfaz Streamlit.

Este módulo solo resume metadatos ya generados por el publicador, TShark y el
agente. No contiene reglas de detección ni modifica resultados.
"""
from __future__ import annotations

from typing import Any

import pandas as pd


def _as_int(value: Any) -> int | None:
    if value is None or value == "":
        return None
    try:
        return int(float(value))
    except (TypeError, ValueError, OverflowError):
        return None


def _value_count(series: pd.Series | None, target: str) -> int | None:
    if series is None:
        return None
    return int(series.fillna("").astype(str).str.upper().eq(target).sum())


def _unique_nonempty(series: pd.Series | None) -> int | None:
    if series is None:
        return None
    values = series.dropna().astype(str).str.strip()
    values = values[~values.isin(["", "-", "nan", "None"])]
    return int(values.nunique())


def _finding_ids(frame: pd.DataFrame) -> set[str]:
    if frame.empty:
        return set()
    if "finding_id" in frame.columns:
        values = frame["finding_id"].fillna("").astype(str).str.strip()
        values = values[values.ne("")]
        if not values.empty:
            return set(values.tolist())
    if "title" in frame.columns:
        values = frame["title"].fillna("").astype(str).str.strip()
        return set(values[values.ne("")].tolist())
    return {f"row-{index}" for index in frame.index}


def summarize_execution_metrics(
    session: dict[str, Any] | None = None,
    manifest: dict[str, Any] | None = None,
    packets: pd.DataFrame | None = None,
    inventory: list[dict[str, Any]] | None = None,
    findings: pd.DataFrame | None = None,
    capture_id: str | None = None,
) -> dict[str, Any]:
    """Resume una sesión/captura y sus hallazgos asociados.

    Los valores ausentes se devuelven como ``None`` (no como cero) para evitar
    presentar como medida real algo que el proyecto no registró.
    """
    session = session or {}
    manifest = manifest or {}
    packets = packets if isinstance(packets, pd.DataFrame) else pd.DataFrame()
    inventory = inventory or []
    has_findings_source = findings is not None
    findings = findings if isinstance(findings, pd.DataFrame) else pd.DataFrame()

    publisher = session.get("publisher") or {}
    requested = _as_int(session.get("count_requested"))
    published = _as_int(publisher.get("published_count"))
    confirmed = _as_int(publisher.get("confirmed_count"))
    if confirmed is None and published is not None and int(publisher.get("qos", 0) or 0) >= 1:
        # publish_demo incrementa published_count únicamente después de
        # wait_for_publish() y de is_published(); para QoS 1 eso confirma PUBACK.
        confirmed = published

    message_counts = manifest.get("mqtt_message_type_counts") or {}
    if not isinstance(message_counts, dict):
        message_counts = {}

    packet_count = _as_int(session.get("packet_rows"))
    if packet_count is None:
        packet_count = _as_int(manifest.get("packet_rows"))
    if packet_count is None and not packets.empty:
        packet_count = int(len(packets))

    decoded_count = _as_int(session.get("mqtt_decoded_packet_rows"))
    if decoded_count is None:
        decoded_count = _as_int(manifest.get("mqtt_decoded_packet_rows"))
    if decoded_count is None and not packets.empty and "mqtt_message_type" in packets:
        decoded_count = int(packets["mqtt_message_type"].fillna("").astype(str).str.strip().ne("").sum())

    tcp_streams = None
    if capture_id:
        matching_inventory = [row for row in inventory if str(row.get("capture", "")) == str(capture_id)]
        if matching_inventory:
            tcp_streams = _as_int(matching_inventory[0].get("tcp_streams"))
    if tcp_streams is None and not packets.empty and "tcp_stream" in packets:
        tcp_streams = _unique_nonempty(packets["tcp_stream"])

    port = _as_int(session.get("port"))
    client_to_broker = broker_to_client = None
    if port is not None and not packets.empty:
        if "destination_port" in packets:
            destination = pd.to_numeric(packets["destination_port"], errors="coerce")
            client_to_broker = int(destination.eq(port).sum())
        if "source_port" in packets:
            source = pd.to_numeric(packets["source_port"], errors="coerce")
            broker_to_client = int(source.eq(port).sum())

    publish_observed = _as_int(message_counts.get("PUBLISH"))
    puback_observed = _as_int(message_counts.get("PUBACK"))
    if publish_observed is None and not packets.empty and "mqtt_message_type" in packets:
        publish_observed = _value_count(packets["mqtt_message_type"], "PUBLISH")
    if puback_observed is None and not packets.empty and "mqtt_message_type" in packets:
        puback_observed = _value_count(packets["mqtt_message_type"], "PUBACK")

    capture_findings = pd.DataFrame()
    global_findings = pd.DataFrame()
    relevant_findings = pd.DataFrame()
    if not findings.empty and "capture" in findings.columns:
        captures = findings["capture"].fillna("").astype(str)
        if capture_id:
            capture_findings = findings[captures.eq(str(capture_id))]
        global_findings = findings[captures.eq("(global)")]
        relevant_findings = pd.concat([capture_findings, global_findings], axis=0).drop_duplicates()
    elif not findings.empty:
        relevant_findings = findings.copy()
        capture_findings = findings.copy()

    unique_finding_ids = _finding_ids(relevant_findings)
    capture_finding_ids = _finding_ids(capture_findings)
    global_finding_ids = _finding_ids(global_findings)
    evidence_count = None
    if not capture_findings.empty:
        if "evidence" in capture_findings.columns:
            with_evidence = capture_findings[
                capture_findings["evidence"].fillna("").astype(str).str.strip().ne("")
            ]
            evidence_count = len(_finding_ids(with_evidence))
        else:
            evidence_count = 0
    elif capture_id:
        evidence_count = 0

    return {
        "messages_requested": requested,
        "messages_published": published,
        "messages_confirmed": confirmed,
        "packets_captured": packet_count,
        "mqtt_packets_decoded": decoded_count,
        "tcp_flows": tcp_streams,
        "packets_client_to_broker": client_to_broker,
        "packets_broker_to_client": broker_to_client,
        "publish_messages_observed": publish_observed,
        "puback_messages_observed": puback_observed,
        "tls_application_data_records": _as_int(
            session.get("tls_application_data_record_count", manifest.get("tls_application_data_record_count"))
        ),
        "unique_findings": len(unique_finding_ids) if has_findings_source else None,
        "capture_findings": len(capture_finding_ids) if has_findings_source else None,
        "global_findings": len(global_finding_ids) if has_findings_source else None,
        "capture_findings_with_evidence": evidence_count,
        "tls_enabled": bool(session.get("tls_enabled", False)),
        "security_profile": session.get("security_profile"),
        "broker_port": port,
    }


def quick_expectation(count: int, interval_ms: int) -> str:
    """Explica, con los umbrales de real_rules, si la regla de frecuencia debería dispararse."""
    from .real_rules import DEFAULT_THRESHOLDS as umbral
    en_ventana = min(count, int(5000 // max(interval_ms, 1)) + 1)
    por_minuto = en_ventana * 12
    limite = int(umbral["publish_rate"])
    max_ms = int(umbral["publish_interval_ms"])
    if interval_ms < max_ms and por_minuto > limite:
        return (f"Con estos valores se publican unos {por_minuto} mensajes por minuto en una ventana de 5 s "
                f"(el umbral es {limite}) con menos de {max_ms} ms entre mensajes: en OPEN y AUTH debería saltar la alerta "
                "de frecuencia alta. En TLS esa regla no ve los PUBLISH porque van cifrados; en su lugar puede marcar "
                "el modelo de anomalías por la temporización.")
    if interval_ms >= max_ms:
        return (f"Con {interval_ms} ms entre mensajes el ritmo es normal: la regla de frecuencia pide menos de "
                f"{max_ms} ms. No debería aparecer la alerta.")
    minimo = limite // 12 + 1
    return (f"El intervalo es corto, pero con {count} mensajes no se llega al umbral en una ventana de 5 s. "
            f"Sube la cantidad a {minimo} o más para que la alerta pueda saltar.")
