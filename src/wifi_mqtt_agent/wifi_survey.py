"""Encuesta de redes Wi-Fi visibles (`netsh wlan show networks mode=bssid`).

Muestra qué seguridad anuncian las redes del entorno, sin modo monitor y sin
capturar tramas. No identifica dispositivos ni valida handshakes WPA3/SAE.
Reconoce Windows en inglés y español.
"""
from __future__ import annotations

import hashlib
import platform
import re
from collections import Counter, defaultdict
from pathlib import Path

from .wifi_snapshot import AYUDA_NETSH, ejecutar_netsh
from .findings import Finding, make_finding


def parse_networks(text: str) -> list[dict]:
    nets, cur = [], None
    for line in text.splitlines():
        m = re.match(r"^\s*SSID\s+\d+\s*:\s*(.*?)\s*$", line)
        if m:
            cur = {"ssid": m.group(1), "auth": "", "cipher": "", "bssids": 0, "signal": 0}
            nets.append(cur)
            continue
        if cur is None:
            continue
        m = re.match(r"^\s*([^:]+?)\s*:\s*(.+?)\s*$", line)
        if not m:
            continue
        k, v = m.group(1).lower(), m.group(2)
        if k in ("authentication", "autenticación", "autenticacion"):
            cur["auth"] = v
        elif k in ("encryption", "cifrado"):
            cur["cipher"] = v
        elif re.match(r"^bssid\s+\d+$", k):
            cur["bssids"] += 1
        elif k in ("signal", "señal", "senal"):
            cur["signal"] = max(cur["signal"], int(re.sub(r"\D", "", v) or 0))
    return nets


def security_class(auth: str) -> str:
    a = auth.lower()
    if "wpa3" in a or "sae" in a:
        return "WPA3"
    if "enterprise" in a or "empresarial" in a:
        return "ENTERPRISE"
    if "wpa2" in a:
        return "WPA2"
    if "wpa" in a:
        return "WPA"
    if "wep" in a:
        return "WEP"
    if "open" in a or "abiert" in a:
        return "OPEN"
    return "UNKNOWN"


def mask(ssid: str) -> str:
    """Oculta nombres de redes ajenas: dos letras + huella corta."""
    if not ssid:
        return "(oculta)"
    return f"{ssid[:2]}***#{hashlib.sha1(ssid.encode()).hexdigest()[:4]}"


def summarize(nets: list[dict]) -> dict:
    classes = Counter(security_class(n["auth"]) for n in nets)
    return {"networks": len(nets), "by_security": dict(classes),
            "open_or_wep_pct": round(100 * (classes["OPEN"] + classes["WEP"]) / len(nets), 1) if nets else None}


def survey_findings(nets: list[dict]) -> list[Finding]:
    groups = defaultdict(set)
    for n in nets:
        if n["ssid"]:
            groups[n["ssid"]].add(security_class(n["auth"]))
    out = []
    for ssid, classes in sorted(groups.items()):
        if len(classes) > 1:
            out.append(make_finding("wifi-survey", "WIFI_SSID_AUTH_MISMATCH",
                                    f"{mask(ssid)} anunciada con {sorted(classes)}"))
    return out


def run_survey(raw_path: str | Path) -> tuple[list[dict], dict]:
    if platform.system() != "Windows":
        raise RuntimeError("wifi-survey está disponible únicamente en Windows")
    codigo, texto = ejecutar_netsh("wlan", "show", "networks", "mode=bssid")
    if codigo != 0:
        detalle = " ".join(texto.split()) or "sin mensaje"
        raise RuntimeError(f"netsh no pudo listar las redes. Windows respondió: {detalle}. {AYUDA_NETSH}")
    out = Path(raw_path).resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(texto, encoding="utf-8")
    nets = parse_networks(texto)
    return nets, summarize(nets)
