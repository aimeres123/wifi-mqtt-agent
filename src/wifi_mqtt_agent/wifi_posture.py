"""Postura del enlace Wi-Fi a partir de la instantánea `netsh wlan show interfaces`.

Alcance: solo la interfaz del propio equipo (no tramas 802.11, no otros clientes).
Reconoce salida de Windows en inglés y español.
"""
from __future__ import annotations

import re
from pathlib import Path

from .findings import Finding, make_finding

KEYS = {
    "ssid": ("ssid",),
    "auth": ("authentication", "autenticación", "autenticacion"),
    "cipher": ("cipher", "cifrado"),
    "radio": ("radio type", "tipo de radio"),
}


def parse_snapshot(text: str) -> dict:
    out: dict = {}
    for line in text.splitlines():
        m = re.match(r"^\s*([^:]+?)\s*:\s*(.+?)\s*$", line)
        if not m:
            continue
        k, v = m.group(1).lower(), m.group(2)
        for name, aliases in KEYS.items():
            if k in aliases and name not in out:  # ignora BSSID y duplicados
                out[name] = v
    return out


def classify(info: dict) -> tuple[str, str]:
    auth = info.get("auth", "").lower()
    cipher = info.get("cipher", "").lower()
    if not auth:
        return "WIFI_UNKNOWN", "Sin campo de autenticación"
    if "wpa3" in auth or "sae" in auth:
        return "WIFI_WPA3", f"Autenticación {info['auth']}, cifrado {info.get('cipher', '?')}"
    if "wep" in auth or "wep" in cipher:
        return "WIFI_WEP", f"Autenticación {info['auth']}"
    if auth in ("open", "abierta", "abierto") or "open" in auth or "abiert" in auth:
        return "WIFI_OPEN", f"Autenticación {info['auth']}, cifrado {info.get('cipher', '?')}"
    if "wpa2" in auth:
        return "WIFI_WPA2", f"Autenticación {info['auth']}, cifrado {info.get('cipher', '?')}"
    if "wpa" in auth:
        return ("WIFI_WPA_TKIP" if "tkip" in cipher else "WIFI_WPA2",
                f"Autenticación {info['auth']}, cifrado {info.get('cipher', '?')}")
    return "WIFI_UNKNOWN", f"Autenticación no reconocida: {info['auth']}"


def wifi_findings(snapshot_path: str | Path) -> list[Finding]:
    p = Path(snapshot_path)
    if not p.exists():
        return []
    info = parse_snapshot(p.read_text(encoding="utf-8", errors="replace"))
    fid, evidence = classify(info)
    return [make_finding("wifi-snapshot", fid, evidence)]
