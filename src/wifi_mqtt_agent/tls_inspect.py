"""Inspección pasiva de handshakes TLS en PCAPNG (sin descifrar).

Reporta ClientHello/ServerHello observables: versiones ofrecidas/negociadas,
suites, y extensiones que indican intento de reanudación de sesión
(pre_shared_key, 41). Es la evidencia observable relacionada con
CVE-2026-34873 (suplantación en reanudación TLS 1.3); NO prueba que el
servidor use Mbed TLS ni que sea vulnerable.
"""
from __future__ import annotations

import struct
from pathlib import Path

from .pcapng_reader import read_tcp_packets

EXT = {41: "pre_shared_key", 43: "supported_versions", 45: "psk_key_exchange_modes",
       35: "session_ticket", 16: "alpn", 42: "early_data"}
VERS = {0x0304: "TLS1.3", 0x0303: "TLS1.2", 0x0302: "TLS1.1", 0x0301: "TLS1.0"}


def _exts(buf: bytes) -> dict[int, bytes]:
    out, pos = {}, 0
    while pos + 4 <= len(buf):
        t, l = struct.unpack_from(">HH", buf, pos)
        out[t] = buf[pos + 4 : pos + 4 + l]
        pos += 4 + l
    return out


def parse_hello(payload: bytes) -> dict | None:
    """Parsea un registro TLS handshake que empieza con ClientHello/ServerHello."""
    try:
        if len(payload) < 9 or payload[0] != 0x16 or payload[1] != 3:
            return None
        htype = payload[5]
        if htype not in (1, 2):
            return None
        hlen = int.from_bytes(payload[6:9], "big")
        body = payload[9 : 9 + hlen]
        pos = 2 + 32
        pos += 1 + body[pos]  # session id
        info: dict = {"kind": "ClientHello" if htype == 1 else "ServerHello",
                      "legacy_version": VERS.get(struct.unpack_from(">H", body, 0)[0], "?")}
        if htype == 1:
            cl = struct.unpack_from(">H", body, pos)[0]
            info["cipher_suites"] = [f"0x{s:04x}" for s in struct.unpack_from(f">{cl//2}H", body, pos + 2)]
            pos += 2 + cl
            pos += 1 + body[pos]  # compression
        else:
            info["cipher_suites"] = [f"0x{struct.unpack_from('>H', body, pos)[0]:04x}"]
            pos += 3
        el = struct.unpack_from(">H", body, pos)[0]
        ex = _exts(body[pos + 2 : pos + 2 + el])
        info["extensions"] = sorted(EXT.get(t, str(t)) for t in ex)
        sv = ex.get(43)
        if sv:
            if htype == 1:
                n = sv[0]
                info["versions"] = [VERS.get(v, hex(v)) for v in struct.unpack_from(f">{n//2}H", sv, 1)]
            else:
                info["versions"] = [VERS.get(struct.unpack(">H", sv[:2])[0], "?")]
        info["psk_offered"] = 41 in ex
        info["psk_selected"] = htype == 2 and 41 in ex
        info["early_data"] = 42 in ex
        return info
    except (IndexError, struct.error):
        return None


def inspect_pcap(path: str | Path) -> list[dict]:
    res = []
    for p in read_tcp_packets(path):
        h = parse_hello(p.payload) if p.payload else None
        if h:
            h.update(frame=p.index, src=f"{p.src}:{p.sport}", dst=f"{p.dst}:{p.dport}")
            res.append(h)
    return res
