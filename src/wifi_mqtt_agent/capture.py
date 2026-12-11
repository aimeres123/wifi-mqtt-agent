"""Utilidades seguras para listar interfaces y capturar el laboratorio local."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path


def find_tshark(explicit_path: str | None = None) -> str:
    if explicit_path:
        path = Path(explicit_path)
        if path.exists():
            return str(path)
        raise FileNotFoundError(f"No existe tshark.exe en: {explicit_path}")
    found = shutil.which("tshark")
    if found:
        return found
    common = Path(r"C:\Program Files\Wireshark\tshark.exe")
    if common.exists():
        return str(common)
    raise FileNotFoundError("No se encontró tshark.exe. Instale Wireshark con Npcap.")


def list_interfaces(tshark_path: str | None = None) -> str:
    exe = find_tshark(tshark_path)
    completed = subprocess.run([exe, "-D"], capture_output=True, text=True, check=True)
    return completed.stdout.strip()


def capture_mqtt(
    interface: str,
    output_path: str | Path,
    duration: int = 60,
    tshark_path: str | None = None,
    all_traffic: bool = False,
) -> Path:
    if duration < 1 or duration > 3600:
        raise ValueError("La duración debe estar entre 1 y 3600 segundos")
    exe = find_tshark(tshark_path)
    output = Path(output_path).resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    command = [exe, "-i", str(interface), "-a", f"duration:{duration}", "-w", str(output)]
    if all_traffic:
        print("Iniciando captura libre: se guarda todo el tráfico de la interfaz.")
    else:
        command[3:3] = ["-f", "tcp port 1883 or tcp port 1884 or tcp port 8883"]
        print("Iniciando captura limitada a los puertos MQTT 1883/1884/8883.")
    subprocess.run(command, check=True)
    return output


def summarize_capture(input_path: str | Path, tshark_path: str | None = None) -> str:
    exe = find_tshark(tshark_path)
    path = Path(input_path)
    if not path.exists():
        raise FileNotFoundError(path)
    completed = subprocess.run(
        [exe, "-r", str(path), "-q", "-z", "io,phs"],
        capture_output=True,
        text=True,
        check=True,
    )
    return completed.stdout.strip()
