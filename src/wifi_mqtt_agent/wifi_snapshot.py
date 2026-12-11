"""Captura una instantánea local de la conexión Wi-Fi de Windows.

No captura tramas 802.11 ni descubre otros dispositivos; registra únicamente
la información que Windows expone para la interfaz del propio equipo.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import platform
import subprocess


AYUDA_NETSH = (
    "Causas habituales: el adaptador Wi-Fi está apagado o desconectado del USB, "
    "el servicio Configuración automática de WLAN está detenido, o los Servicios de ubicación de Windows "
    "están desactivados. En Windows 11 abre Configuración, Privacidad y seguridad, Ubicación, "
    "y activa los Servicios de ubicación y el acceso de las aplicaciones de escritorio."
)


def ejecutar_netsh(*argumentos: str) -> tuple[int, str]:
    """Ejecuta netsh y devuelve su código de salida y su texto.

    El lanzador usa chcp 65001, así que Windows responde en UTF-8. Si alguien abre la
    interfaz sin el lanzador, responde en cp850. Se prueban ambos, igual que lan_recon con ARP.
    """
    hecho = subprocess.run(["netsh", *argumentos], capture_output=True, check=False)
    crudo = hecho.stdout or hecho.stderr
    for codificacion in ("utf-8", "cp850"):
        try:
            return hecho.returncode, crudo.decode(codificacion)
        except UnicodeDecodeError:
            continue
    return hecho.returncode, crudo.decode("utf-8", "replace")


def save_wifi_snapshot(output_path: str | Path) -> Path:
    if platform.system() != "Windows":
        raise RuntimeError("wifi-snapshot está disponible únicamente en Windows")

    codigo, texto = ejecutar_netsh("wlan", "show", "interfaces")
    if codigo != 0:
        detalle = " ".join(texto.split()) or "sin mensaje"
        raise RuntimeError(f"netsh no pudo leer el estado del Wi-Fi. Windows respondió: {detalle}. {AYUDA_NETSH}")
    output = Path(output_path).resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    content = (
        f"WiFi-MQTT Agent — instantánea Wi-Fi local\n"
        f"Fecha UTC: {datetime.now(timezone.utc).isoformat()}\n"
        "Fuente: netsh wlan show interfaces\n"
        "Alcance: interfaz del propio equipo; no es captura 802.11.\n\n"
        f"{texto}\n"
    )
    output.write_text(content, encoding="utf-8")
    return output
