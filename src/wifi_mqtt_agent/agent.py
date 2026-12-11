"""Agente: analiza capturas PCAPNG y produce hallazgos ordenados por severidad."""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

import pandas as pd

from .device_inventory import build_device_table, device_findings, render_devices_md
from .explain_check import validate_findings
from .lan_recon import lan_findings
from .wifi80211 import analyze_80211, wifi80211_findings
from .wifi_posture import wifi_findings
from .wifi_survey import parse_networks, survey_findings
from .findings import Finding, make_finding, sort_findings
from . import flow_anomaly
from .pcapng_reader import read_tcp_packets
from .real_rules import evaluate_real_rules
from .tls_inspect import inspect_pcap

LAB_PORTS = {1883: "OPEN", 1884: "AUTH", 8883: "TLS"}


def mqtt_connect_info(payload: bytes) -> dict | None:
    """Detecta un CONNECT MQTT en claro y sus banderas de credenciales."""
    try:
        if not payload or payload[0] != 0x10:
            return None
        pos = 1
        while payload[pos] & 0x80:
            pos += 1
        pos += 1
        nlen = int.from_bytes(payload[pos:pos + 2], "big")
        if payload[pos + 2:pos + 2 + nlen] not in (b"MQTT", b"MQIsdp"):
            return None
        flags = payload[pos + 2 + nlen + 1]
        return {"username": bool(flags & 0x80), "password": bool(flags & 0x40)}
    except IndexError:
        return None


def inventory(path: Path) -> dict:
    pk = read_tcp_packets(path)
    ports = Counter(p.dport for p in pk if p.dport in LAB_PORTS)
    port = ports.most_common(1)[0][0] if ports else None
    clients = sorted({f"{p.src}" for p in pk if p.dport == port})
    streams = {(p.src, p.sport) for p in pk if p.dport == port}
    connects = [c for p in pk if (c := mqtt_connect_info(p.payload))]
    return {"capture": path.stem, "port": port, "profile": LAB_PORTS.get(port, "DESCONOCIDO"),
            "clients": clients, "tcp_streams": len(streams), "tcp_packets": len(pk),
            "mqtt_connects_clear": len(connects),
            "connect_with_credentials": sum(1 for c in connects if c["username"])}


def analyze_capture(path: Path) -> tuple[dict, list[Finding]]:
    inv = inventory(path)
    name, out = inv["capture"], []
    if inv["profile"] == "OPEN" and inv["mqtt_connects_clear"]:
        out.append(make_finding(name, "MQTT_PLAINTEXT_NO_AUTH",
                                f"{inv['mqtt_connects_clear']} CONNECT en claro sin usuario en el puerto 1883"))
    if inv["profile"] == "AUTH" and inv["connect_with_credentials"]:
        out.append(make_finding(name, "MQTT_CREDENTIALS_IN_CLEAR",
                                f"{inv['connect_with_credentials']} CONNECT en claro con bandera de usuario/contraseña (puerto 1884)"))
    if inv["profile"] == "TLS":
        hellos = inspect_pcap(path)
        ch = [h for h in hellos if h["kind"] == "ClientHello"]
        sh = [h for h in hellos if h["kind"] == "ServerHello"]
        inv["tls"] = {"client_hellos": len(ch), "server_hellos": len(sh),
                      "negotiated": [h.get("versions") for h in sh],
                      "cipher_suites_selected": [h["cipher_suites"][0] for h in sh]}
        if any(h["psk_offered"] for h in ch):
            n_psk = sum(1 for h in ch if h["psk_offered"])
            n_acc = sum(1 for h in sh if h.get("psk_selected"))
            out.append(make_finding(name, "TLS_RESUMPTION_OBSERVED",
                                    f"{n_psk} de {len(ch)} ClientHello con pre_shared_key; "
                                    f"{n_acc} ServerHello seleccionó la clave precompartida (reanudación aceptada)",
                                    "pendiente de verificar componente"))
        elif sh:
            out.append(make_finding(name, "TLS_NO_RESUMPTION",
                                    f"{len(ch)} ClientHello sin pre_shared_key; versión negociada {sh[0].get('versions')}"))
        if any(h.get("versions") and h["versions"][0] != "TLS1.3" for h in sh):
            out.append(make_finding(name, "TLS_LEGACY_VERSION", f"Negociado {sh[0].get('versions')}"))
    return inv, out


def _rule_findings(scored: pd.DataFrame) -> list[Finding]:
    out = []
    for r in scored.itertuples(index=False):
        if r.rule_high_frequency:
            out.append(make_finding(r.capture_id, "BEHAVIOR_HIGH_PUBLISH_FREQUENCY",
                                    f"{r.max_publish_rate_per_minute_5s:.0f} publicaciones/min (ventana 5 s), "
                                    f"intervalo medio {r.mean_intra_stream_publish_interval_ms:.0f} ms"))
        if r.rule_short_connections:
            out.append(make_finding(r.capture_id, "BEHAVIOR_SHORT_CONNECTIONS",
                                    f"{r.connection_count} conexiones, {r.connections_per_minute:.1f}/min, "
                                    f"duración media {r.mean_flow_observed_duration_s:.2f} s"))
    return out


def behavior_findings(features_csv: Path, captures: set[str] | None = None) -> list[Finding]:
    """Reglas de comportamiento sobre la tabla de características del proyecto.
    Si se indican capturas, solo se evalúan esas."""
    if not features_csv.exists():
        return []
    df = pd.read_csv(features_csv, encoding="utf-8-sig")
    if captures is not None:
        df = df[df["capture_id"].astype(str).isin(captures)]
        if df.empty:
            return []
    return _rule_findings(evaluate_real_rules(df))


def live_behavior_findings(capture: Path) -> list[Finding]:
    """Reglas de comportamiento calculadas directamente desde el PCAPNG, sin tabla previa."""
    from .watch import features_from_packets
    feats = features_from_packets(read_tcp_packets(capture))
    if feats is None:
        return []
    feats["capture_id"] = capture.stem
    return _rule_findings(evaluate_real_rules(pd.DataFrame([feats])))


def _flow_model(raw_dir: Path, model_path: Path | None = None):
    """Carga (o entrena y guarda) el detector por conexión TCP. Devuelve None si faltan datos de referencia."""
    root = Path(raw_dir).resolve().parent.parent
    path = Path(model_path) if model_path else root / "models" / "flow_anomaly_local.joblib"
    try:
        return flow_anomaly.load(path)
    except Exception:
        pass
    if model_path:  # ruta indicada a mano: no se reentrena, solo se usa si existe
        return None
    try:
        ben = flow_anomaly.build_local_flows(root)
        ben = ben[ben.label == 0]
        if ben.capture_id.nunique() < 10:
            return None
        model = flow_anomaly.fit(ben)
        flow_anomaly.save(model, path, {"trained_on": f"{ben.capture_id.nunique()} sesiones benignas"})
        return model
    except Exception:
        return None


def flow_findings(capture: Path, model) -> list[Finding]:
    if model is None:
        return []
    t = flow_anomaly.flow_alerts(capture, model)
    if t.empty or not t.flow_alert.any():
        return []
    a = t[t.flow_alert == 1]
    return [make_finding(capture.stem, "FLOW_ANOMALY_TIMING",
                         f"{len(a)} de {len(t)} conexiones TCP anómalas: duración mediana {a.duration_s.median():.2f} s, "
                         f"{a.pkts_per_s.median():.0f} paquetes/s (umbral de anomalía {model['threshold']:.3f})")]


def run_agent(raw_dir: Path, features_csv: Path, out_dir: Path, wifi_snapshot: Path | None = None,
              wifi_survey: Path | None = None, lan_scan: Path | None = None,
              live_features: bool = False, flow_model_path: Path | None = None) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    files = sorted(f for f in Path(raw_dir).rglob("*.pcapng") if "discarded" not in f.parts)
    inventories, findings, devices = [], [], []
    fmodel = _flow_model(raw_dir, flow_model_path)
    for f in files:
        inv, fnd = analyze_capture(f)
        inventories.append(inv)
        findings += fnd
        devices += build_device_table(f)
        findings += wifi80211_findings(analyze_80211(f))
        findings += flow_findings(f, fmodel)
        if live_features:
            findings += live_behavior_findings(f)
    findings += device_findings(devices)
    if lan_scan is not None and Path(lan_scan).exists():
        findings += lan_findings(json.loads(Path(lan_scan).read_text(encoding="utf-8")))
    if not live_features:
        findings += behavior_findings(features_csv, {f.stem for f in files})
    if wifi_snapshot is not None:
        findings += wifi_findings(wifi_snapshot)
    if wifi_survey is not None and Path(wifi_survey).exists():
        findings += survey_findings(parse_networks(Path(wifi_survey).read_text(encoding="utf-8", errors="replace")))
    findings.append(make_finding("(global)", "CVE_2025_66442_NOT_ASSESSABLE",
                                 "Sin acceso a binario/compilación del dispositivo", "no verificable"))
    findings = sort_findings(findings)
    pd.DataFrame([f.as_dict() for f in findings]).to_csv(out_dir / "agent_findings.csv", index=False, encoding="utf-8-sig")
    pd.DataFrame(devices).to_csv(out_dir / "agent_devices.csv", index=False, encoding="utf-8-sig")
    (out_dir / "agent_inventory.json").write_text(json.dumps(inventories, indent=2, ensure_ascii=False), encoding="utf-8")
    validation = validate_findings(findings)
    (out_dir / "explanation_validation.json").write_text(json.dumps(validation, indent=2, ensure_ascii=False), encoding="utf-8")
    summary = Counter(f.severity for f in findings)
    (out_dir / "agent_report.md").write_text(render_report(findings, inventories, summary, devices), encoding="utf-8")
    return {"captures": len(files), "devices": len(devices), "findings": len(findings), "by_severity": dict(summary),
            "explanation_pass_rate_pct": validation["pass_rate_pct"]}


def render_report(findings, inventories, summary, devices=None) -> str:
    lines = ["# Informe del agente", "", "Resumen por severidad: " +
             ", ".join(f"{k}={v}" for k, v in summary.items()), "", "## Inventario", "",
             "| Captura | Perfil | Puerto | Flujos TCP | Paquetes |", "|---|---|---|---|---|"]
    lines += [f"| {i['capture']} | {i['profile']} | {i['port']} | {i['tcp_streams']} | {i['tcp_packets']} |" for i in inventories]
    if devices:
        lines += ["", "## Clientes/dispositivos observados (tipo heurístico)", "", render_devices_md(devices)]
    lines += ["", "## Hallazgos (de mayor a menor severidad)", ""]
    seen = set()
    for f in findings:
        lines += [f"### [{f.severity}] {f.title} — {f.capture}", f"- **Evidencia:** {f.evidence}",
                  f"- **Estado:** {f.status}  ·  **CWE:** {f.cwe or 'n/a'}"]
        if f.finding_id not in seen:  # explicación completa solo la primera vez
            lines += [f"- **Qué significa:** {f.explanation}", f"- **Recomendación:** {f.recommendation}"]
            seen.add(f.finding_id)
        lines.append("")
    return "\n".join(lines)
