"""Runner aislado para las tareas lanzadas desde la interfaz Streamlit.

No contiene lógica de detección: delega analyze y evaluate-flow al CLI existente.
Para evaluate-flow conserva el modelo que ya exista en models/ y copia el nuevo
artefacto a la carpeta versionada de esa ejecución antes de restaurar el anterior.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]


def no_context_args(run_root: Path) -> list[str]:
    """Analiza solo la captura de esta prueba: no mezcla el Wi-Fi ni la LAN guardados del proyecto."""
    nada = str(run_root / "sin_contexto")
    return ["--wifi-snapshot", nada, "--wifi-survey", nada, "--lan-scan", nada,
            "--live-features", "--flow-model", str(ROOT / "models" / "flow_anomaly_local.joblib")]


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def read_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def write_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(temp, path)


def update_state(path: Path, job_id: str, **updates: Any) -> dict[str, Any]:
    state = read_json(path)
    if state.get("job_id") != job_id:
        state = {"job_id": job_id}
    state.update(updates)
    write_json(path, state)
    return state


def append_history(path: Path, item: dict[str, Any]) -> None:
    try:
        history = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(history, list):
            history = []
    except (OSError, json.JSONDecodeError):
        history = []
    history.insert(0, item)
    write_json(path, history[:250])


def run_child(command: list[str], env: dict[str, str]) -> int:
    print("[WEB] Ejecutando:", subprocess.list2cmdline(command) if os.name == "nt" else " ".join(command), flush=True)
    child = subprocess.Popen(
        command,
        cwd=ROOT,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=None,
        stderr=None,
        shell=False,
    )
    return child.wait()


def preserve_agent_model(artifact_dir: Path, child_command: list[str], env: dict[str, str]) -> int:
    model_paths = [ROOT / "models" / "flow_anomaly_local.joblib", ROOT / "models" / "flow_anomaly_local.json"]
    backup_dir = artifact_dir / ".model_backup"
    backup_dir.mkdir(parents=True, exist_ok=True)
    existed: dict[Path, bool] = {}
    for path in model_paths:
        existed[path] = path.exists()
        if path.exists():
            shutil.copy2(path, backup_dir / path.name)

    return_code = 1
    try:
        return_code = run_child(child_command, env)
    finally:
        exported = artifact_dir / "model_artifacts"
        for path in model_paths:
            if path.exists():
                exported.mkdir(parents=True, exist_ok=True)
                shutil.copy2(path, exported / path.name)
            if existed[path]:
                shutil.copy2(backup_dir / path.name, path)
        shutil.rmtree(backup_dir, ignore_errors=True)
    return return_code


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Ejecutor local de tareas de la interfaz WiFi-MQTT Agent")
    parser.add_argument("--mode", required=True, choices=[
        "analyze", "evaluate-flow", "evaluate", "record-session", "convert-pcap",
        "wifi-snapshot", "wifi-survey", "lan-scan", "devices", "setup-broker", "capture",
        "quick-test", "lan-test",
    ])
    parser.add_argument("--job-state", required=True)
    parser.add_argument("--job-id", required=True)
    parser.add_argument("--history-file", required=True)
    parser.add_argument("--artifact-dir", default="")
    parser.add_argument("command_args", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    command_args = list(args.command_args)
    if command_args and command_args[0] == "--":
        command_args = command_args[1:]

    state_path = Path(args.job_state)
    history_path = Path(args.history_file)
    artifact_dir = Path(args.artifact_dir) if args.artifact_dir else None
    started_at = now_iso()
    update_state(state_path, args.job_id, status="running", pid=os.getpid(), started_at=started_at)
    env = os.environ.copy()
    src_path = str(ROOT / "src")
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = src_path + (os.pathsep + existing if existing else "")
    env["PYTHONUNBUFFERED"] = "1"

    if args.mode == "quick-test":
        # Prueba rápida: primero captura y envío de mensajes, luego análisis.
        # Se muestran los comandos tal como se escribirían en una terminal.
        run_root = Path(command_args[command_args.index("--root") + 1])
        print("=== PASO 1 de 2: enviar mensajes MQTT y capturar el tráfico ===", flush=True)
        print("> python -m wifi_mqtt_agent record-session " + " ".join(command_args), flush=True)
        return_code = run_child([sys.executable, "-u", "-m", "wifi_mqtt_agent", "record-session", *command_args], env)
        if return_code == 0:
            analyze_args = [
                "--raw-dir", str(run_root / "data" / "raw" / "sessions"),
                "--output-dir", str(run_root / "analisis"),
                *no_context_args(run_root),
            ]
            print("", flush=True)
            print("=== PASO 2 de 2: analizar la captura con el agente ===", flush=True)
            print("> python -m wifi_mqtt_agent analyze " + " ".join(analyze_args), flush=True)
            return_code = run_child([sys.executable, "-u", "-m", "wifi_mqtt_agent", "analyze", *analyze_args], env)
    elif args.mode == "lan-test":
        # Captura en la tarjeta de red mientras un dispositivo externo publica, y luego análisis.
        run_root = Path(command_args[command_args.index("--root") + 1])
        capture_args = [a for i, a in enumerate(command_args)
                        if a != "--root" and (i == 0 or command_args[i - 1] != "--root")]
        print("=== PASO 1 de 2: capturar el tráfico de la red ===", flush=True)
        print("> python -m wifi_mqtt_agent capture " + " ".join(capture_args), flush=True)
        return_code = run_child([sys.executable, "-u", "-m", "wifi_mqtt_agent", "capture", *capture_args], env)
        if return_code == 0:
            analyze_args = ["--raw-dir", str(run_root / "captura"), "--output-dir", str(run_root / "analisis"), *no_context_args(run_root)]
            print("", flush=True)
            print("=== PASO 2 de 2: analizar la captura con el agente ===", flush=True)
            print("> python -m wifi_mqtt_agent analyze " + " ".join(analyze_args), flush=True)
            return_code = run_child([sys.executable, "-u", "-m", "wifi_mqtt_agent", "analyze", *analyze_args], env)
    elif args.mode in {
        "analyze", "evaluate-flow", "evaluate", "record-session",
        "wifi-snapshot", "wifi-survey", "lan-scan", "devices", "setup-broker", "capture",
    }:
        child_command = [sys.executable, "-u", "-m", "wifi_mqtt_agent", args.mode, *command_args]
        if artifact_dir is not None:
            return_code = preserve_agent_model(artifact_dir, child_command, env)
        else:
            return_code = run_child(child_command, env)
    else:
        if len(command_args) != 3:
            print("[WEB] Conversión PCAP: se requieren TShark, origen y destino.", file=sys.stderr, flush=True)
            return_code = 2
        else:
            tshark, source, destination = command_args
            Path(destination).parent.mkdir(parents=True, exist_ok=True)
            child_command = [tshark, "-r", source, "-F", "pcapng", "-w", destination]
            return_code = run_child(child_command, env)
            if return_code == 0 and (not Path(destination).exists() or Path(destination).stat().st_size == 0):
                print("[WEB] TShark terminó sin generar un PCAPNG válido.", file=sys.stderr, flush=True)
                return_code = 3

    finished_at = now_iso()
    status = "completed" if return_code == 0 else "failed"
    current = update_state(
        state_path,
        args.job_id,
        status=status,
        return_code=int(return_code),
        finished_at=finished_at,
    )
    append_history(
        history_path,
        {
            "job_id": args.job_id,
            "mode": args.mode,
            "label": current.get("label", args.mode),
            "status": status,
            "return_code": int(return_code),
            "started_at": current.get("started_at", started_at),
            "finished_at": finished_at,
            "log_file": current.get("log_file"),
            "output_dir": current.get("output_dir"),
            "source_file": current.get("source_file"),
        },
    )
    print(f"[WEB] {args.mode}: {status} (código {return_code}).", flush=True)
    return int(return_code)


if __name__ == "__main__":
    raise SystemExit(main())
