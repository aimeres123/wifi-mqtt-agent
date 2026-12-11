"""Inventario pasivo de clientes/dispositivos MQTT a partir de capturas PCAPNG.

Identifica cada cliente por su ``client_id`` (visible solo en MQTT sin TLS) o,
bajo TLS, por la huella JA3 del ClientHello. Agrega cadencia, tamaño de carga y
tópicos, y propone un tipo de dispositivo mediante reglas heurísticas.

Limitaciones que deben constar en la documentación:
- El tipo de dispositivo es una heurística sobre el texto de los tópicos y la
  cadencia; no identifica fabricante ni modelo.
- Bajo TLS no hay client_id ni tópicos visibles; varios dispositivos con la misma
  librería TLS comparten huella JA3 y no se pueden distinguir.
- No se reensamblan segmentos TCP: un paquete MQTT partido en dos segmentos se
  analiza de forma parcial.
"""
from __future__ import annotations

import hashlib
import re
import struct
from collections import Counter
from pathlib import Path
from typing import Iterator

from .findings import Finding, make_finding
from .pcapng_reader import read_tcp_packets

# Misma convención que agent.LAB_PORTS (se repite para evitar una importación circular).
LAB_PORTS = {1883: "OPEN", 1884: "AUTH", 8883: "TLS"}

GREASE = {0x0A0A + 0x1010 * i for i in range(16)}

TYPE_KEYWORDS = [
    ("cámara / video", ("cam", "video", "snapshot", "rtsp", "stream")),
    ("asistente de voz", ("voice", "assistant", "speaker", "alexa", "audio")),
    ("medidor de energía", ("power", "energy", "meter", "watt")),
    ("actuador (luz, enchufe, cerradura)", ("lock", "door", "switch", "relay", "light", "lamp", "plug")),
    ("sensor ambiental", ("temp", "humid", "sensor", "telemetry", "climate", "env")),
]

GENERIC_CLIENT_ID = re.compile(r"^(client|device|dev|mqtt|esp|esp32|esp8266|arduino|test|sensor|iot)[-_]?\d{0,3}$", re.I)


def _varint(buf: bytes, pos: int) -> tuple[int, int]:
    mult, val = 1, 0
    for _ in range(4):
        b = buf[pos]
        pos += 1
        val += (b & 0x7F) * mult
        if not b & 0x80:
            return val, pos
        mult *= 128
    raise ValueError("longitud restante inválida")


def iter_mqtt_packets(payload: bytes) -> Iterator[tuple[int, int, bytes]]:
    """Itera los paquetes MQTT contenidos en un segmento TCP: (tipo, banderas, cuerpo)."""
    pos = 0
    while pos < len(payload):
        try:
            first = payload[pos]
            length, p = _varint(payload, pos + 1)
        except (IndexError, ValueError):
            return
        ptype = first >> 4
        if ptype == 0:
            return
        body = payload[p:p + length]
        yield ptype, first & 0x0F, body
        if len(body) < length:  # segmento truncado
            return
        pos = p + length


def parse_connect(body: bytes) -> dict | None:
    try:
        nlen = int.from_bytes(body[0:2], "big")
        proto = body[2:2 + nlen]
        if proto not in (b"MQTT", b"MQIsdp"):
            return None
        pos = 2 + nlen
        level, flags = body[pos], body[pos + 1]
        keepalive = int.from_bytes(body[pos + 2:pos + 4], "big")
        pos += 4
        if level == 5:
            plen, pos = _varint(body, pos)
            pos += plen
        cl = int.from_bytes(body[pos:pos + 2], "big")
        client_id = body[pos + 2:pos + 2 + cl].decode("utf-8", "replace")
        return {"protocol": proto.decode(), "level": level, "clean_session": bool(flags & 0x02),
                "will": bool(flags & 0x04), "username": bool(flags & 0x80), "password": bool(flags & 0x40),
                "keepalive_s": keepalive, "client_id": client_id}
    except (IndexError, ValueError):
        return None


def parse_publish(flags: int, body: bytes) -> dict | None:
    try:
        tlen = int.from_bytes(body[0:2], "big")
        topic = body[2:2 + tlen].decode("utf-8", "replace")
        pos = 2 + tlen + (2 if (flags >> 1) & 3 else 0)
        return {"topic": topic, "payload_bytes": max(len(body) - pos, 0), "qos": (flags >> 1) & 3,
                "retain": bool(flags & 1)}
    except IndexError:
        return None


def ja3(payload: bytes, stable: bool = True) -> tuple[str, str] | None:
    """Huella JA3 de un ClientHello (cadena y MD5). El MD5 identifica, no protege nada.

    Con ``stable=True`` (por defecto) se omiten las extensiones pre_shared_key (41) y padding (21):
    así un mismo cliente conserva su huella al reanudar una sesión, que de otro modo la cambiaría.
    Es una variante del JA3 original, por lo que no es comparable con bases públicas de JA3.
    """
    try:
        if len(payload) < 9 or payload[0] != 0x16 or payload[5] != 1:
            return None
        body = payload[9:]
        version = struct.unpack_from(">H", body, 0)[0]
        pos = 34
        pos += 1 + body[pos]
        cl = struct.unpack_from(">H", body, pos)[0]
        suites = [s for s in struct.unpack_from(f">{cl // 2}H", body, pos + 2) if s not in GREASE]
        pos += 2 + cl
        pos += 1 + body[pos]
        el = struct.unpack_from(">H", body, pos)[0]
        ext, groups, pformats = [], [], []
        p, end = pos + 2, pos + 2 + el
        while p + 4 <= min(end, len(body)):
            t, ln = struct.unpack_from(">HH", body, p)
            data = body[p + 4:p + 4 + ln]
            if t not in GREASE and not (stable and t in (21, 41)):
                ext.append(t)
            if t == 10 and len(data) >= 2:
                n = struct.unpack_from(">H", data, 0)[0]
                groups = [g for g in struct.unpack_from(f">{n // 2}H", data, 2) if g not in GREASE]
            elif t == 11 and data:
                pformats = list(data[1:1 + data[0]])
            p += 4 + ln
        text = f"{version},{'-'.join(map(str, suites))},{'-'.join(map(str, ext))}," \
               f"{'-'.join(map(str, groups))},{'-'.join(map(str, pformats))}"
        return text, hashlib.md5(text.encode(), usedforsecurity=False).hexdigest()
    except (IndexError, struct.error):
        return None


def classify_device(topics: list[str], mean_payload: float | None) -> tuple[str, str]:
    """Tipo de dispositivo por reglas transparentes. Devuelve (tipo, base de la decisión)."""
    low = " ".join(topics).lower()
    for label, words in TYPE_KEYWORDS:
        hit = next((w for w in words if w in low), None)
        if hit:
            return label, f"palabra clave en tópico: «{hit}»"
    if mean_payload is not None and mean_payload > 1000:
        return "emisor de cargas grandes (posible multimedia)", f"carga media {mean_payload:.0f} B (baja confianza)"
    return "no clasificado", "sin palabras clave ni señal de tamaño"


def build_device_table(path: str | Path) -> list[dict]:
    """Un registro por cliente/dispositivo observado en la captura."""
    pk = read_tcp_packets(path)
    ports = Counter(p.dport for p in pk if p.dport in LAB_PORTS)
    if not ports:
        return []
    port = ports.most_common(1)[0][0]
    profile = LAB_PORTS[port]
    devices: dict[str, dict] = {}
    streams: dict[tuple, list] = {}
    for p in pk:
        if p.dport == port and p.payload:
            streams.setdefault((p.src, p.sport), []).append(p)
    for _, packets in sorted(streams.items(), key=lambda kv: kv[1][0].ts):
        key, meta, pubs = None, {}, []
        for p in packets:
            if profile == "TLS":
                if key is None and (fp := ja3(p.payload)):
                    key, meta = "tls-" + fp[1][:12], {"tls_ja3": fp[1]}
                continue
            for ptype, flags, body in iter_mqtt_packets(p.payload):
                if ptype == 1 and flags == 0 and (c := parse_connect(body)):
                    key, meta = c["client_id"] or "(vacío)", c
                elif ptype == 3 and (pub := parse_publish(flags, body)):
                    pubs.append((p.ts, pub))
        key = key or "(sin CONNECT visible)"
        d = devices.setdefault(key, {"meta": meta, "connections": 0, "pubs": []})
        d["connections"] += 1
        d["pubs"] += pubs
    rows = []
    for key, d in devices.items():
        pubs, meta = d["pubs"], d["meta"]
        times = sorted(t for t, _ in pubs)
        dur = times[-1] - times[0] if len(times) > 1 else 0.0
        topics = [t for t, _ in Counter(x["topic"] for _, x in pubs).most_common(5)]
        sizes = [x["payload_bytes"] for _, x in pubs]
        mean_payload = sum(sizes) / len(sizes) if sizes else None
        if profile == "TLS":
            dtype, basis = "no determinable (carga cifrada)", "TLS: tópicos y client_id no visibles"
        else:
            dtype, basis = classify_device(topics, mean_payload)
        rows.append({
            "capture": Path(path).stem, "profile": profile, "port": port, "device_key": key,
            "client_id": meta.get("client_id", ""), "mqtt_version": meta.get("level", ""),
            "keepalive_s": meta.get("keepalive_s", ""), "clean_session": meta.get("clean_session", ""),
            "username_flag": meta.get("username", ""), "tls_ja3": meta.get("tls_ja3", ""),
            "connections": d["connections"], "publishes": len(pubs),
            "publish_rate_per_min": round(60 * (len(times) - 1) / dur, 1) if dur > 0 else None,
            "mean_publish_interval_ms": round(1000 * dur / (len(times) - 1), 1) if dur > 0 else None,
            "mean_payload_bytes": round(mean_payload, 1) if mean_payload is not None else None,
            "topics": ";".join(topics), "device_type_guess": dtype, "type_basis": basis})
    return rows


def device_findings(devices: list[dict]) -> list[Finding]:
    out = []
    for d in devices:
        cid = d.get("client_id") or ""
        if cid and (len(cid) < 4 or GENERIC_CLIENT_ID.match(cid)):
            out.append(make_finding(d["capture"], "MQTT_GENERIC_CLIENT_ID",
                                    f"client_id «{cid}» ({len(cid)} caracteres) en el puerto {d['port']}"))
    return out


def render_devices_md(devices: list[dict]) -> str:
    lines = ["| Captura | Perfil | Dispositivo | Conex. | PUBLISH | Tipo (heurístico) | Base |",
             "|---|---|---|---|---|---|---|"]
    for d in devices:
        lines.append(f"| {d['capture']} | {d['profile']} | {d['device_key']} | {d['connections']} | "
                     f"{d['publishes']} | {d['device_type_guess']} | {d['type_basis']} |")
    return "\n".join(lines)
