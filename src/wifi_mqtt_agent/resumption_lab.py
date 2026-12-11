"""Laboratorio de reanudación TLS 1.3 contra el broker local (puerto 8883).

Genera tráfico REAL con un ClientHello que ofrece pre_shared_key (reanudación por
ticket) para comprobar que el detector del agente se activa. No explota ninguna
vulnerabilidad: solo reproduce la condición observable de reanudación.
"""
from __future__ import annotations

import getpass
import socket
import ssl
import subprocess
import time
from pathlib import Path

from .agent import analyze_capture
from .capture import find_tshark


def _connect_packet(client_id: str, username: str | None, password: str | None) -> bytes:
    cid = client_id.encode()
    var = b"\x00\x04MQTT\x04"
    flags = 0x02
    payload = len(cid).to_bytes(2, "big") + cid
    if username is not None:
        flags |= 0x80
        payload += len(username.encode()).to_bytes(2, "big") + username.encode()
    if password is not None:
        flags |= 0x40
        payload += len(password.encode()).to_bytes(2, "big") + password.encode()
    body = var + bytes([flags]) + b"\x00\x3c" + payload
    return b"\x10" + bytes([len(body)]) + body  # longitud < 128


def run_resumption_client(host: str, port: int, cafile: str, username: str | None,
                          password: str | None, rounds: int = 3) -> list[dict]:
    """Abre `rounds` conexiones TLS; desde la segunda intenta reanudar con el ticket."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(cafile)
    ctx.check_hostname = False  # cadena verificada con la CA del laboratorio
    session, results = None, []
    for i in range(rounds):
        with socket.create_connection((host, port), timeout=5) as raw:
            with ctx.wrap_socket(raw, server_hostname=host, session=session) as tls:
                tls.sendall(_connect_packet(f"resume-lab-{i}", username, password))
                tls.settimeout(3)
                try:
                    tls.recv(16)  # CONNACK; además procesa los tickets post-handshake
                except (socket.timeout, ssl.SSLError):
                    pass
                results.append({"round": i + 1, "version": tls.version(),
                                "session_reused": bool(tls.session_reused)})
                session = tls.session
    return results


def record_resumption_session(interface: str, output_pcap: str | Path, cafile: str,
                              username: str, rounds: int = 3, port: int = 8883,
                              host: str = "127.0.0.1", tshark_path: str | None = None) -> dict:
    password = getpass.getpass("Contraseña MQTT: ")  # antes de iniciar la captura
    out = Path(output_pcap).resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    proc = subprocess.Popen([find_tshark(tshark_path), "-i", str(interface), "-f", f"tcp port {port}",
                             "-w", str(out)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(3)
        results = run_resumption_client(host, port, cafile, username, password, rounds)
        time.sleep(2)
    finally:
        proc.terminate()
        proc.wait(timeout=10)
    inv, fnd = analyze_capture(out)
    return {"client_results": results, "inventory": inv, "findings": [f.as_dict() for f in fnd]}
