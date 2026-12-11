"""Reconocimiento acotado de la red local propia: equipos vecinos y exposición de MQTT.

Pensado para la red doméstica del propio usuario (referencia metodológica: medición de
exposición de brokers MQTT en [7], reducida a la LAN). Es activo, por lo que el comando exige
confirmación explícita. Alcance deliberadamente limitado:
- Solo prueba equipos que ya figuran en la tabla ARP del PC (no barre subredes).
- Solo conecta a los puertos 1883, 1884 y 8883.
- La prueba de acceso anónimo envía un único CONNECT sin credenciales y se desconecta.
No identifica fabricantes ni modelos, no usa Wi-Fi en modo monitor y no sustituye un escaneo
completo de la red.
"""
from __future__ import annotations

import ipaddress
import re
import secrets
import socket
import ssl
import subprocess
from concurrent.futures import ThreadPoolExecutor

from .findings import Finding, make_finding

PORT_KIND = {1883: "plain", 1884: "plain", 8883: "tls"}
SSDP_ADDR = ("239.255.255.250", 1900)
MAC_RE = re.compile(r"((?:[0-9a-f]{2}[-:]){5}[0-9a-f]{2})", re.I)
IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")


def parse_arp(text: str) -> list[dict]:
    """Parsea la salida de ``arp -a`` (Windows en español o inglés): IP privadas unicast."""
    hosts, seen = [], set()
    for line in text.splitlines():
        ip_m, mac_m = IP_RE.search(line), MAC_RE.search(line)
        if not ip_m or not mac_m:
            continue
        try:
            ip = ipaddress.ip_address(ip_m.group(1))
        except ValueError:
            continue
        mac = mac_m.group(1).lower().replace("-", ":")
        if (not ip.is_private or ip.is_multicast or ip.is_loopback or ip.is_link_local
                or ip.packed[-1] == 255 or mac == "ff:ff:ff:ff:ff:ff" or str(ip) in seen):
            continue
        seen.add(str(ip))
        hosts.append({"ip": str(ip), "mac": mac})
    return hosts


def read_arp_table() -> list[dict]:
    raw = subprocess.run(["arp", "-a"], capture_output=True, timeout=15, check=False).stdout
    for enc in ("utf-8", "cp850"):
        try:
            return parse_arp(raw.decode(enc))
        except UnicodeDecodeError:
            continue
    return parse_arp(raw.decode("utf-8", "replace"))


def tcp_open(ip: str, port: int, timeout: float = 0.6) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def mqtt_anonymous_probe(ip: str, port: int, timeout: float = 2.0) -> int | None:
    """Envía un CONNECT sin credenciales y devuelve el código de retorno del CONNACK (0 = aceptado)."""
    cid = "wma-probe-" + secrets.token_hex(3)
    body = b"\x00\x04MQTT\x04\x02\x00\x3c" + len(cid).to_bytes(2, "big") + cid.encode()
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(b"\x10" + bytes([len(body)]) + body)
            data = s.recv(4)
            if len(data) >= 4 and data[0] == 0x20:
                s.sendall(b"\xe0\x00")
                return data[3]
    except OSError:
        pass
    return None


def tls_probe(ip: str, port: int, timeout: float = 3.0) -> dict | None:
    """Handshake TLS sin validar certificado: solo registra versión y suite negociadas."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # observación de la configuración, no una conexión confiable
    try:
        with socket.create_connection((ip, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=None) as s:
                return {"version": s.version(), "cipher": s.cipher()[0]}
    except (OSError, ssl.SSLError):
        return None


def parse_ssdp_response(data: bytes) -> dict:
    headers = {}
    for line in data.decode("utf-8", "replace").splitlines()[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return {"server": headers.get("server", ""), "location": headers.get("location", ""),
            "st": headers.get("st", ""), "usn": headers.get("usn", "")}


def ssdp_discover(timeout: float = 3.0) -> dict[str, dict]:
    """Descubrimiento UPnP/SSDP por multidifusión; devuelve {ip: respuesta}."""
    msg = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\n"
           "MX: 2\r\nST: ssdp:all\r\n\r\n").encode()
    found: dict[str, dict] = {}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        try:
            s.sendto(msg, SSDP_ADDR)
            while True:
                data, addr = s.recvfrom(4096)
                found.setdefault(addr[0], parse_ssdp_response(data))
        except OSError:
            pass
    return found


def scan_hosts(hosts: list[dict], ports: dict[int, str] | None = None, probe_anonymous: bool = False,
               ssdp: dict[str, dict] | None = None) -> list[dict]:
    ports = ports or PORT_KIND

    def one(host: dict) -> dict:
        res = dict(host, open_ports=[], ssdp=(ssdp or {}).get(host["ip"], {}))
        for port, kind in ports.items():
            if not tcp_open(host["ip"], port):
                continue
            entry = {"port": port, "kind": kind, "anonymous_connack": None, "tls": None}
            if kind == "plain" and probe_anonymous:
                entry["anonymous_connack"] = mqtt_anonymous_probe(host["ip"], port)
            if kind == "tls":
                entry["tls"] = tls_probe(host["ip"], port)
            res["open_ports"].append(entry)
        return res

    with ThreadPoolExecutor(max_workers=16) as ex:
        return list(ex.map(one, hosts))


def lan_findings(results: list[dict]) -> list[Finding]:
    out = []
    for h in results:
        name = f"lan:{h['ip']}"
        for o in h.get("open_ports", []):
            where = f"{h['ip']}:{o['port']}"
            if o["kind"] == "plain":
                if o.get("anonymous_connack") == 0:
                    out.append(make_finding(name, "LAN_MQTT_ANONYMOUS_ACCEPTED",
                                            f"CONNECT sin credenciales aceptado (CONNACK 0) en {where}"))
                else:
                    extra = ("; autenticación no probada" if o.get("anonymous_connack") is None
                             else f"; CONNACK {o['anonymous_connack']} al CONNECT anónimo")
                    out.append(make_finding(name, "LAN_MQTT_PLAINTEXT_PORT_OPEN",
                                            f"puerto {o['port']}/tcp abierto en {h['ip']}{extra}"))
            elif o["kind"] == "tls":
                t = o.get("tls")
                detail = f"{t['version']} / {t['cipher']}" if t else "handshake TLS no completado"
                out.append(make_finding(name, "LAN_MQTT_TLS_PORT_OPEN", f"puerto {o['port']}/tcp en {h['ip']}: {detail}"))
                if t and t["version"] in ("TLSv1.2",):
                    out.append(make_finding(name, "TLS_LEGACY_VERSION", f"Negociado {t['version']} en {where}"))
    return out
