"""Monitoreo continuo: captura ventanas con TShark y emite alertas en vivo.

`features_from_packets` trabaja sobre paquetes ya leídos, por lo que puede validarse
offline contra capturas existentes. En TLS (8883) los PUBLISH no son visibles: solo
se evalúan señales de conexión (cantidad, frecuencia y duración de flujos).
"""
from __future__ import annotations

import json
import subprocess
import tempfile
import time
from pathlib import Path

import pandas as pd

from .agent import LAB_PORTS, analyze_capture, mqtt_connect_info
from .capture import find_tshark
from .findings import make_finding, sort_findings
from .pcapng_reader import TcpPacket, read_tcp_packets
from .real_rules import evaluate_real_rules


def mqtt_types(payload: bytes) -> list[int]:
    """Tipos de mensaje MQTT contenidos en un segmento (sin reensamblado entre segmentos)."""
    out, pos = [], 0
    while pos < len(payload):
        t = payload[pos] >> 4
        if t < 1 or t > 14:
            break
        pos += 1; mult, rl = 1, 0
        while pos < len(payload):
            b = payload[pos]; pos += 1
            rl += (b & 127) * mult; mult *= 128
            if not b & 128:
                break
        out.append(t); pos += rl
    return out


def features_from_packets(pk: list[TcpPacket], duration_s: float | None = None) -> dict | None:
    port = next((p.dport for p in pk if p.dport in LAB_PORTS), None)
    if port is None:
        return None
    up = [p for p in pk if p.dport == port]
    t0, t1 = min(p.ts for p in pk), max(p.ts for p in pk)
    dur = duration_s if duration_s else max(t1 - t0, 1e-6)
    streams: dict = {}
    for p in pk:
        key = (p.src, p.sport) if p.dport == port else (p.dst, p.dport)
        lo, hi = streams.get(key, (p.ts, p.ts))
        streams[key] = (min(lo, p.ts), max(hi, p.ts))
    pubs = sorted(p.ts for p in up for t in mqtt_types(p.payload) if t == 3) if port != 8883 else []
    max_rate = 0.0
    for a in pubs:
        n = sum(1 for b in pubs if a <= b < a + 5)
        max_rate = max(max_rate, n * 12.0)
    per_stream: dict = {}
    for p in up:
        if port != 8883:
            per_stream.setdefault(p.sport, []).extend(p.ts for t in mqtt_types(p.payload) if t == 3)
    gaps = [(b - a) * 1000 for ts in per_stream.values() for a, b in zip(sorted(ts), sorted(ts)[1:])]
    connects = sum(1 for p in up if p.flags & 0x02 and not p.flags & 0x10)  # SYN
    return {"port": port, "capture_duration_s": dur, "publish_count": len(pubs),
            "max_publish_rate_per_minute_5s": max_rate,
            "mean_intra_stream_publish_interval_ms": (sum(gaps) / len(gaps)) if gaps else 1e9,
            "connection_count": connects, "connections_per_minute": connects / dur * 60,
            "mean_flow_observed_duration_s": sum(h - l for l, h in streams.values()) / len(streams)}


def evaluate_window(pk: list[TcpPacket], label: str, duration_s: float | None = None) -> list:
    f = features_from_packets(pk, duration_s)
    if f is None:
        return []
    r = evaluate_real_rules(pd.DataFrame([f])).iloc[0]
    out = []
    if r.rule_high_frequency:
        out.append(make_finding(label, "BEHAVIOR_HIGH_PUBLISH_FREQUENCY",
                                f"{f['max_publish_rate_per_minute_5s']:.0f} pub/min en ventana de 5 s"))
    if r.rule_short_connections:
        out.append(make_finding(label, "BEHAVIOR_SHORT_CONNECTIONS",
                                f"{f['connection_count']} conexiones, {f['connections_per_minute']:.1f}/min"))
    return out


def watch(interface: str, window_s: int = 30, windows: int = 10, log_path: Path | None = None,
          tshark_path: str | None = None) -> int:
    exe, total = find_tshark(tshark_path), 0
    for i in range(windows):
        with tempfile.TemporaryDirectory() as td:
            pcap = Path(td) / "w.pcapng"
            subprocess.run([exe, "-i", str(interface), "-f", "tcp port 1883 or tcp port 1884 or tcp port 8883",
                            "-a", f"duration:{window_s}", "-w", str(pcap)], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            label = f"ventana-{i + 1}@{time.strftime('%H:%M:%S')}"
            _, posture = analyze_capture(pcap)
            fnd = sort_findings([f for f in posture if f.severity != "INFO"]
                                + evaluate_window(read_tcp_packets(pcap), label, window_s))
        for f in fnd:
            line = f"[{f.severity}] {label}: {f.title} — {f.evidence}"
            print(line, flush=True)
            if log_path:
                with open(log_path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps({**f.as_dict(), "capture": label}, ensure_ascii=False) + "\n")
        total += len(fnd)
        if not fnd:
            print(f"[OK] {label}: sin alertas", flush=True)
    return total
