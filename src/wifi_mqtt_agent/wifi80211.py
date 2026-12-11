"""Análisis pasivo de tramas 802.11 en PCAPNG: postura de seguridad anunciada por los AP.

Lee tramas de gestión (beacon, probe response, association request) y de autenticación, con
enlace IEEE 802.11 (105) o radiotap (127). Extrae SSID, suites de cifrado y de autenticación
del elemento RSN, bandera PMF y tramas SAE, y clasifica cada red (abierta, WEP, WPA-TKIP, WPA2,
WPA3 o modo transición WPA2/WPA3).

Alcance honesto:
- Este equipo no captura 802.11 (sin modo monitor). El módulo se valida con tramas construidas en
  las pruebas y, si el usuario las aporta, con capturas públicas; NO con tráfico propio.
- Solo describe lo que el AP anuncia; no evalúa el handshake criptográfico SAE ni WPA2 de 4 vías,
  ni confirma que el AP sea vulnerable a ataque alguno.
- Las tramas de datos y la mayoría de las de control no se analizan.
"""
from __future__ import annotations

import struct
from collections import Counter
from pathlib import Path

from .findings import Finding, make_finding
from .pcapng_reader import _blocks

AKM_NAMES = {1: "802.1X", 2: "PSK", 3: "FT-802.1X", 4: "FT-PSK", 5: "802.1X-SHA256", 6: "PSK-SHA256",
             8: "SAE", 9: "FT-SAE", 18: "OWE"}
CIPHER_NAMES = {1: "WEP-40", 2: "TKIP", 4: "CCMP", 5: "WEP-104", 8: "GCMP", 9: "GCMP-256"}
PSK_AKMS, SAE_AKMS, ENT_AKMS = {2, 4, 6}, {8, 9}, {1, 3, 5}
WIFI_OUI = b"\x00\x0f\xac"


def iter_frames(path: str | Path):
    """Devuelve (índice, marca de tiempo, trama 802.11) de las interfaces 802.11/radiotap."""
    data = Path(path).read_bytes()
    links, resol, idx = [], [], 0
    for btype, body in _blocks(data):
        if btype == 1:
            links.append(struct.unpack_from("<H", body, 0)[0])
            resol.append(1e6)
        elif btype == 6 and len(body) >= 20:
            iface, hi, lo, caplen, _ = struct.unpack_from("<IIIII", body, 0)
            idx += 1
            link = links[iface] if iface < len(links) else -1
            frame = body[20:20 + caplen]
            if link == 127 and len(frame) >= 4:  # radiotap
                frame = frame[struct.unpack_from("<H", frame, 2)[0]:]
            elif link != 105:
                continue
            yield idx, ((hi << 32) | lo) / 1e6, frame


def _ies(buf: bytes):
    pos = 0
    while pos + 2 <= len(buf):
        eid, ln = buf[pos], buf[pos + 1]
        yield eid, buf[pos + 2:pos + 2 + ln]
        pos += 2 + ln


def parse_rsn(data: bytes) -> dict | None:
    try:
        pos = 2 + 4  # versión + cifrado de grupo
        group = data[2:6]
        n = struct.unpack_from("<H", data, pos)[0]
        pw = [data[pos + 2 + 4 * i:pos + 6 + 4 * i] for i in range(n)]
        pos += 2 + 4 * n
        m = struct.unpack_from("<H", data, pos)[0]
        akm = [data[pos + 2 + 4 * i:pos + 6 + 4 * i] for i in range(m)]
        pos += 2 + 4 * m
        caps = struct.unpack_from("<H", data, pos)[0] if pos + 2 <= len(data) else 0
        sel = lambda suites: sorted({s[3] for s in suites if s[:3] == WIFI_OUI})
        return {"group": sel([group]), "pairwise": sel(pw), "akm": sel(akm),
                "mfpr": bool(caps & 0x0040), "mfpc": bool(caps & 0x0080)}
    except (IndexError, struct.error):
        return None


def classify(rsn: dict | None, wpa1: bool, privacy: bool) -> str:
    if rsn:
        akm = set(rsn["akm"])
        if 18 in akm and not (akm & (PSK_AKMS | SAE_AKMS)):
            return "OWE"
        if akm & SAE_AKMS and akm & PSK_AKMS:
            return "WPA3_TRANSITION"
        if akm & SAE_AKMS:
            return "WPA3"
        if akm & ENT_AKMS and not akm & PSK_AKMS:
            return "WPA2_ENTERPRISE"
        if set(rsn["pairwise"]) == {2}:
            return "WPA_TKIP"
        return "WPA2"
    if wpa1:
        return "WPA_TKIP"
    return "WEP" if privacy else "OPEN"


def parse_mgmt(frame: bytes) -> dict | None:
    """Parsea beacon (8), probe response (5) y association request (0); devuelve datos de la red."""
    if len(frame) < 24 or (frame[0] >> 2) & 3 != 0:
        return None
    subtype = frame[0] >> 4
    hdr = 24 + (4 if frame[1] & 0x80 else 0)
    bssid = ":".join(f"{b:02x}" for b in frame[16:22])
    if subtype in (8, 5):
        fixed, cap_off = 12, hdr + 10
    elif subtype == 0:
        fixed, cap_off = 4, hdr
    else:
        return None
    if len(frame) < hdr + fixed:
        return None
    privacy = bool(struct.unpack_from("<H", frame, cap_off)[0] & 0x0010)
    ssid, rsn, wpa1 = "", None, False
    for eid, d in _ies(frame[hdr + fixed:]):
        if eid == 0:
            ssid = d.decode("utf-8", "replace")
        elif eid == 48:
            rsn = parse_rsn(d)
        elif eid == 221 and d[:4] == b"\x00\x50\xf2\x01":
            wpa1 = True
    return {"bssid": bssid, "ssid": ssid, "kind": classify(rsn, wpa1, privacy), "rsn": rsn,
            "frame_subtype": subtype}


def parse_auth(frame: bytes) -> dict | None:
    if len(frame) < 30 or (frame[0] >> 2) & 3 != 0 or frame[0] >> 4 != 11:
        return None
    hdr = 24 + (4 if frame[1] & 0x80 else 0)
    algo, seq, status = struct.unpack_from("<HHH", frame, hdr)
    return {"algorithm": algo, "seq": seq, "status": status}


def analyze_80211(path: str | Path) -> dict | None:
    """Redes anunciadas y resumen de tramas SAE; None si la captura no tiene tramas 802.11."""
    nets: dict[str, dict] = {}
    sae, seen = Counter(), 0
    for _, _, fr in iter_frames(path):
        seen += 1
        if (n := parse_mgmt(fr)):
            nets.setdefault(n["bssid"], n)
        elif (a := parse_auth(fr)) and a["algorithm"] == 3:  # SAE
            sae["commit" if a["seq"] == 1 else "confirm"] += 1
            if a["status"] == 76:
                sae["anti_clogging_token_requested"] += 1
            elif a["status"] not in (0,):
                sae["status_other"] += 1
    return {"capture": Path(path).stem, "frames_80211": seen, "networks": list(nets.values()),
            "sae": dict(sae)} if seen else None


def describe(n: dict) -> str:
    r = n["rsn"]
    if not r:
        return f"«{n['ssid']}» ({n['bssid']}): sin elemento RSN"
    akm = "+".join(AKM_NAMES.get(a, str(a)) for a in r["akm"])
    cip = "+".join(CIPHER_NAMES.get(c, str(c)) for c in r["pairwise"])
    return (f"«{n['ssid']}» ({n['bssid']}): AKM {akm}; cifrado {cip}; PMF requerido={r['mfpr']}, "
            f"PMF disponible={r['mfpc']}")


FINDING_BY_KIND = {"OPEN": "AP80211_OPEN", "WEP": "AP80211_WEP", "WPA_TKIP": "AP80211_WPA_TKIP",
                   "WPA2": "AP80211_WPA2", "WPA3_TRANSITION": "AP80211_WPA3_TRANSITION", "WPA3": "AP80211_WPA3"}


def wifi80211_findings(result: dict | None) -> list[Finding]:
    out: list[Finding] = []
    if not result:
        return out
    cap = result["capture"]
    for n in result["networks"]:
        if (fid := FINDING_BY_KIND.get(n["kind"])):
            out.append(make_finding(cap, fid, describe(n)))
        r = n["rsn"]
        if r and n["kind"] in ("WPA2", "WPA3_TRANSITION", "WPA3") and not r["mfpr"]:
            out.append(make_finding(cap, "AP80211_PMF_NOT_REQUIRED", describe(n)))
    if result["sae"]:
        s = result["sae"]
        out.append(make_finding(cap, "AP80211_SAE_OBSERVED",
                                f"{s.get('commit', 0)} tramas SAE commit, {s.get('confirm', 0)} confirm, "
                                f"{s.get('anti_clogging_token_requested', 0)} solicitudes de token anti-congestión"))
    return out
