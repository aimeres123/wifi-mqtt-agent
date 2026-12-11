"""Controles explícitos y acotados para liberar puertos MQTT en Windows."""
from __future__ import annotations

import os
import subprocess
from pathlib import Path
import ntpath

LAB_PORTS = {1883, 1884, 8883}


def is_mosquitto_executable(process_name: str | None, executable_path: str | None) -> bool:
    """Solo acepta un ejecutable cuyo nombre real sea mosquitto.exe."""
    name = ntpath.basename(str(process_name or "")).casefold()
    executable = ntpath.basename(str(executable_path or "")).casefold()
    return name == "mosquitto.exe" and executable == "mosquitto.exe"


def request_stop_mosquitto_listener(
    *, port: int, expected_pid: int, expected_exe: str, project_root: str | Path
) -> str:
    """Solicita UAC y ejecuta un script que revalida PID, puerto y ejecutable antes de detenerlo.

    No mata procesos arbitrarios. El script elevado vuelve a comprobar que el PID
    siga escuchando en el puerto indicado y que su binario sea exactamente la
    ruta que se inspeccionó desde Streamlit.
    """
    if int(port) not in LAB_PORTS:
        raise ValueError("Solo se pueden liberar los puertos de laboratorio 1883, 1884 y 8883.")
    if int(expected_pid) <= 0:
        raise ValueError("El PID del proceso no es válido.")
    if not is_mosquitto_executable("mosquitto.exe", expected_exe):
        raise ValueError("El ejecutable inspeccionado no es mosquitto.exe.")
    if os.name != "nt":
        raise RuntimeError("La liberación con autorización UAC solo está disponible en Windows.")

    try:
        import psutil
        listeners = [
            conn for conn in psutil.net_connections(kind="inet")
            if conn.status == psutil.CONN_LISTEN
            and conn.pid == int(expected_pid)
            and conn.laddr
            and int(conn.laddr.port) == int(port)
        ]
        if not listeners:
            raise RuntimeError("El proceso ya no escucha en ese puerto. Actualiza el estado antes de reintentar.")
        process = psutil.Process(int(expected_pid))
        if process.name().casefold() != "mosquitto.exe":
            raise RuntimeError("El PID ahora pertenece a otro programa; no se ha detenido nada.")
        actual_exe = process.exe()
        if os.path.normcase(os.path.abspath(actual_exe)) != os.path.normcase(os.path.abspath(expected_exe)):
            raise RuntimeError("La ruta del ejecutable cambió desde la inspección; no se ha detenido nada.")
    except RuntimeError:
        raise
    except Exception as exc:
        raise RuntimeError(f"No se pudo revalidar el proceso que ocupa el puerto: {exc}") from exc

    root = Path(project_root).resolve()
    script = root / "scripts" / "liberar_puerto_mosquitto.ps1"
    if not script.is_file():
        raise FileNotFoundError(f"No se encontró el script de liberación: {script}")
    powershell = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    if not os.path.isfile(powershell):
        powershell = "powershell.exe"

    parameters = subprocess.list2cmdline([
        "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script),
        "-Port", str(int(port)), "-ExpectedPid", str(int(expected_pid)),
        "-ExpectedExe", str(Path(expected_exe)),
    ])
    try:
        import ctypes
        shell_execute = ctypes.windll.shell32.ShellExecuteW
        # ShellExecuteW devuelve HINSTANCE (puntero); c_int truncaría el handle
        # en Windows x64 y podría confundirse con un fallo aunque UAC se abra.
        shell_execute.restype = ctypes.c_void_p
        shell_execute.argtypes = [
            ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_wchar_p,
            ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_int,
        ]
        result = shell_execute(None, "runas", powershell, parameters, str(root), 1)
    except Exception as exc:
        raise RuntimeError(f"No se pudo solicitar elevación de Windows: {exc}") from exc
    if int(result) <= 32:
        if int(result) == 5:
            raise RuntimeError("Windows rechazó la solicitud de elevación. No se ha detenido ningún proceso.")
        raise RuntimeError(f"ShellExecuteW no pudo abrir el asistente elevado (código {int(result)}).")
    return (
        f"Solicitud de administrador enviada para detener únicamente mosquitto.exe (PID {expected_pid}) "
        f"y liberar el puerto {port}. Acepta el aviso UAC de Windows."
    )
