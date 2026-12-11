"""Lector mínimo de PCAPNG en Python puro (sin TShark).

Solo extrae paquetes TCP/IPv4 con payload. Soporta enlaces Null/Loopback (0),
Ethernet (1) y Raw IP (101). No reensambla segmentos TCP ni descifra nada.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator


@dataclass
class TcpPacket:
    index: int
    ts: float
    src: str
    sport: int
    dst: str
    dport: int
    flags: int
    payload: bytes


def _blocks(data: bytes) -> Iterator[tuple[int, bytes]]:
    pos, n = 0, len(data)
    while pos + 12 <= n:
        btype, blen = struct.unpack_from("<II", data, pos)
        if blen < 12 or pos + blen > n:
            break
        yield btype, data[pos + 8 : pos + blen - 4]
        pos += blen


def _ip_tcp(frame: bytes, linktype: int):
    if linktype == 0:
        frame = frame[4:]
    elif linktype == 1:
        if len(frame) < 14 or frame[12:14] != b"\x08\x00":
            return None
        frame = frame[14:]
    elif linktype != 101:
        return None
    if len(frame) < 20 or frame[0] >> 4 != 4 or frame[9] != 6:
        return None
    ihl = (frame[0] & 15) * 4
    total = struct.unpack_from(">H", frame, 2)[0]
    tcp = frame[ihl:total]
    if len(tcp) < 20:
        return None
    sport, dport = struct.unpack_from(">HH", tcp, 0)
    off = (tcp[12] >> 4) * 4
    ip = lambda b: ".".join(str(x) for x in b)
    return ip(frame[12:16]), sport, ip(frame[16:20]), dport, tcp[13], tcp[off:]


def _tsresol(body: bytes) -> float:
    """Divisor de la marca de tiempo (opción if_tsresol, código 9); por defecto µs."""
    pos = 8
    while pos + 4 <= len(body):
        code, ln = struct.unpack_from("<HH", body, pos)
        if code == 0:
            break
        if code == 9 and ln >= 1:
            v = body[pos + 4]
            return float(2 ** (v & 0x7F)) if v & 0x80 else float(10 ** v)
        pos += 4 + ((ln + 3) & ~3)
    return 1e6


def read_tcp_packets(path: str | Path) -> list[TcpPacket]:
    data = Path(path).read_bytes()
    links: list[int] = []
    resol: list[float] = []
    out: list[TcpPacket] = []
    idx = 0
    for btype, body in _blocks(data):
        if btype == 1:  # Interface Description Block
            links.append(struct.unpack_from("<H", body, 0)[0])
            resol.append(_tsresol(body))
        elif btype == 6 and len(body) >= 20:  # Enhanced Packet Block
            iface, hi, lo, caplen, _ = struct.unpack_from("<IIIII", body, 0)
            idx += 1
            frame = body[20 : 20 + caplen]
            parsed = _ip_tcp(frame, links[iface] if iface < len(links) else 1)
            if parsed:
                ts = ((hi << 32) | lo) / (resol[iface] if iface < len(resol) else 1e6)
                out.append(TcpPacket(idx, ts, *parsed))
    return out
