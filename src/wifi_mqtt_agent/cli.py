"""CLI principal del prototipo WiFi-MQTT Agent."""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pandas as pd

from . import __version__
from .broker_setup import create_local_broker_files
from .capture import capture_mqtt, list_interfaces, summarize_capture
from .pcap_extractor import extract_pcap
from .detection import train_model, load_artifact, score_events
from .evaluation import evaluate
from .experiment import record_benign_session
from .mqtt_demo import publish_demo
from .simulation import generate_dataset
from .real_rules import evaluate_real_rules, DEFAULT_THRESHOLDS
from .wifi_snapshot import save_wifi_snapshot
from .agent import run_agent
from .batch import run_batch, build_real_dataset
from .wifi_survey import run_survey
from .watch import watch as run_watch
from .real_evaluation import run as run_real_holdout
from .external_evaluation import run as run_external
from .flow_anomaly import evaluate_local as run_flow_eval
from .resumption_lab import record_resumption_session
from .device_inventory import build_device_table
from .wifi80211 import analyze_80211, wifi80211_findings
from .lan_recon import read_arp_table, scan_hosts, ssdp_discover, lan_findings

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DATASET = ROOT / "data" / "processed" / "events_synthetic.csv"
DEFAULT_MODEL = ROOT / "models" / "isolation_forest_synthetic_720.joblib"
DEFAULT_RESULTS = ROOT / "results"
DEFAULT_REAL_DATASET = ROOT / "data" / "processed" / "experiments" / "real_session_features.csv"
DEFAULT_REAL_RULE_RESULTS = ROOT / "results" / "real_rules"


def _doctor() -> int:
    print(f"WiFi-MQTT Agent {__version__}")
    print(f"Python: {sys.version.split()[0]}")
    for package in ["numpy", "pandas", "sklearn", "joblib", "paho", "cryptography", "psutil"]:
        try:
            available = importlib.util.find_spec(package) is not None
        except ModuleNotFoundError:
            available = False
        print(f"{'OK' if available else 'FALTA'}  {package}")
    defaults = {
        "mosquitto": Path(r"C:\Program Files\Mosquitto\mosquitto.exe"),
        "tshark": Path(r"C:\Program Files\Wireshark\tshark.exe"),
    }
    for command, default_path in defaults.items():
        found = shutil.which(command)
        if found:
            print(f"OK  {found}  {command}")
        elif default_path.exists():
            print(f"OK  {default_path}  {command}")
        else:
            print(f"NO ENCONTRADO  {command}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wifi-mqtt-agent",
        description="Prototipo académico local para análisis de seguridad Wi-Fi/MQTT.",
    )
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("doctor", help="Verifica Python, dependencias y herramientas externas")

    setup = sub.add_parser("setup-broker", help="Genera configuraciones Mosquitto local y certificados TLS")
    setup.add_argument("--root", default=str(ROOT))

    sim = sub.add_parser("simulate-data", help="Genera 720 eventos sintéticos etiquetados")
    sim.add_argument("--output", default=str(DEFAULT_DATASET))
    sim.add_argument("--seed", type=int, default=42)

    train = sub.add_parser("train", help="Entrena Isolation Forest usando solo train legítimo")
    train.add_argument("--dataset", default=str(DEFAULT_DATASET))
    train.add_argument("--model", default=str(DEFAULT_MODEL))

    ev = sub.add_parser("evaluate", help="Evalúa reglas, IA e híbrido en test independiente")
    ev.add_argument("--dataset", default=str(DEFAULT_DATASET))
    ev.add_argument("--model", default=str(DEFAULT_MODEL))
    ev.add_argument("--output-dir", default=str(DEFAULT_RESULTS))

    real_ev = sub.add_parser(
        "evaluate-real-rules",
        help="Evalúa reglas experimentales sobre capturas MQTT reales consolidadas",
    )
    real_ev.add_argument("--dataset", default=str(DEFAULT_REAL_DATASET))
    real_ev.add_argument("--output-dir", default=str(DEFAULT_REAL_RULE_RESULTS))

    an = sub.add_parser("analyze", help="Agente: hallazgos por severidad desde capturas PCAPNG")
    an.add_argument("--raw-dir", default=str(ROOT / "data" / "raw"))
    an.add_argument("--features", default=str(DEFAULT_REAL_DATASET))
    an.add_argument("--wifi-snapshot", default=str(ROOT / "data" / "raw" / "wifi-snapshot.txt"))
    an.add_argument("--wifi-survey", default=str(ROOT / "data" / "raw" / "wifi-survey.txt"))
    an.add_argument("--lan-scan", default=str(ROOT / "data" / "raw" / "lan-scan.json"))
    an.add_argument("--output-dir", default=str(ROOT / "results" / "agent"))
    an.add_argument("--live-features", action="store_true",
                    help="Calcula las reglas de comportamiento desde cada PCAPNG en lugar de usar la tabla del proyecto")
    an.add_argument("--flow-model", default=None, help="Ruta del modelo por conexión (por defecto, el de models/)")

    dv = sub.add_parser("devices", help="Inventario de clientes/dispositivos MQTT desde capturas PCAPNG (sin TShark)")
    dv.add_argument("--raw-dir", default=str(ROOT / "data" / "raw"))
    dv.add_argument("--output", default=str(ROOT / "results" / "agent" / "devices.csv"))

    w8 = sub.add_parser("wifi80211", help="Analiza tramas 802.11 (beacons/RSN/SAE) de una captura PCAPNG existente")
    w8.add_argument("--input", required=True)

    ls = sub.add_parser("lan-scan", help="Reconocimiento de la LAN propia: equipos ARP y exposición de MQTT")
    ls.add_argument("--yes-own-network", action="store_true", help="Confirma que la red analizada es de tu propiedad")
    ls.add_argument("--probe-anonymous", action="store_true", help="Envía un CONNECT sin credenciales a los puertos sin TLS")
    ls.add_argument("--ssdp", action="store_true", help="Añade descubrimiento UPnP/SSDP")
    ls.add_argument("--output", default=str(ROOT / "data" / "raw" / "lan-scan.json"))

    rl = sub.add_parser("resumption-lab", help="Captura reanudación TLS 1.3 real contra el broker 8883")
    rl.add_argument("--interface", required=True)
    rl.add_argument("--username", required=True)
    rl.add_argument("--rounds", type=int, default=3)
    rl.add_argument("--cafile", default=str(ROOT / "certs" / "ca.crt"))
    rl.add_argument("--output", default=str(ROOT / "data" / "raw" / "sessions" / "resumption-lab-01.pcapng"))

    rh = sub.add_parser("evaluate-real-holdout", help="Evaluación con protocolo desarrollo/prueba sobre capturas reales")
    rh.add_argument("--dev", default=str(DEFAULT_REAL_DATASET))
    rh.add_argument("--test", default=str(ROOT / "data" / "processed" / "experiments" / "holdout" / "holdout-complete.csv"))
    rh.add_argument("--output-dir", default=str(ROOT / "results" / "real_holdout"))

    ex = sub.add_parser("evaluate-external", help="Módulo E: Isolation Forest sobre MQTT-IoT-IDS2020 (dataset externo)")
    ex.add_argument("--data-dir", required=True, help="Carpeta con biflow_*.csv / uniflow_*.csv")
    ex.add_argument("--kind", choices=["biflow", "uniflow"], default="biflow")
    ex.add_argument("--quantile", type=float, default=0.95)
    ex.add_argument("--variant", choices=["baseline", "improved"], default="baseline")
    ex.add_argument("--output-dir", default=str(ROOT / "results" / "external_mqtt_iot_ids2020"))

    fl = sub.add_parser("evaluate-flow", help="Módulo E2: Isolation Forest por conexión TCP en capturas locales (LOSO + holdout)")
    fl.add_argument("--quantile", type=float, default=0.99)
    fl.add_argument("--output-dir", default=str(ROOT / "results" / "flow_anomaly_local"))

    wt = sub.add_parser("watch", help="Monitoreo continuo con alertas por ventana (requiere TShark/Npcap)")
    wt.add_argument("--interface", required=True)
    wt.add_argument("--window-seconds", type=int, default=30)
    wt.add_argument("--windows", type=int, default=10)
    wt.add_argument("--log", default=str(ROOT / "results" / "watch_alerts.jsonl"))

    sv = sub.add_parser("wifi-survey", help="Encuesta de redes Wi-Fi visibles (Windows, sin modo monitor)")
    sv.add_argument("--output", default=str(ROOT / "data" / "raw" / "wifi-survey.txt"))

    rb = sub.add_parser("record-batch", help="Graba un lote planificado de sesiones reales (benignas y A1)")
    rb.add_argument("--interface", required=True)
    rb.add_argument("--username", required=True)
    rb.add_argument("--ca-file", default=str(ROOT / "certs" / "ca.crt"))
    rb.add_argument("--benign-per-port", type=int, default=6)
    rb.add_argument("--a1-per-port", type=int, default=4)
    rb.add_argument("--ports", default="1883,1884,8883")
    rb.add_argument("--plan", default=str(ROOT / "data" / "processed" / "experiments" / "batch_plan.csv"))

    bd = sub.add_parser("build-real-dataset", help="Construye dev_v2/test_v2 con las sesiones del lote")
    bd.add_argument("--plan", default=str(ROOT / "data" / "processed" / "experiments" / "batch_plan.csv"))
    bd.add_argument("--output-dir", default=str(ROOT / "data" / "processed" / "experiments" / "v2"))

    demo = sub.add_parser("demo", help="Genera alertas de ejemplo para eventos de prueba")
    demo.add_argument("--dataset", default=str(DEFAULT_DATASET))
    demo.add_argument("--model", default=str(DEFAULT_MODEL))
    demo.add_argument("--limit", type=int, default=12)

    broker = sub.add_parser("mqtt-publish", help="Publica mensajes MQTT de prueba benignos en un broker local")
    broker.add_argument("--host", default="127.0.0.1")
    broker.add_argument("--port", type=int, default=1883)
    broker.add_argument("--count", type=int, default=20)
    broker.add_argument("--interval", type=float, default=0.5)
    broker.add_argument("--tls", action="store_true")
    broker.add_argument("--ca-file", default=None)
    broker.add_argument("--username", default=None)
    broker.add_argument("--password", default=None, help="Evítelo en terminales compartidas; si se omite, se solicita de forma oculta")

    cap = sub.add_parser("capture", help="Captura tráfico MQTT del laboratorio con TShark")
    cap.add_argument("--list-interfaces", action="store_true")
    cap.add_argument("--interface", default=None)
    cap.add_argument("--duration", type=int, default=60)
    cap.add_argument("--output", default=str(ROOT / "data" / "raw" / "mqtt-lab.pcapng"))
    cap.add_argument("--tshark", default=None)
    cap.add_argument("--all-traffic", action="store_true", help="Guarda todo el tráfico, sin filtrar puertos MQTT")

    summ = sub.add_parser("summarize-pcap", help="Resume una captura PCAPNG con TShark")
    summ.add_argument("input")
    summ.add_argument("--tshark", default=None)

    extract = sub.add_parser("extract-pcap", help="Extrae paquetes y ventanas de características desde PCAP/PCAPNG")
    extract.add_argument("input", help="Ruta de la captura PCAP o PCAPNG")
    extract.add_argument("--output-dir", default=str(ROOT / "data" / "processed" / "captures"))
    extract.add_argument("--window-seconds", type=int, default=5)
    extract.add_argument("--tshark", default=None)

    session = sub.add_parser(
        "record-session",
        help="Captura, genera y registra una sesión benigna MQTT local de forma reproducible",
    )
    session.add_argument("--interface", required=True, help="Índice o identificador de interfaz TShark/Npcap")
    session.add_argument("--port", type=int, choices=[1883, 1884, 8883], required=True)
    session.add_argument("--count", type=int, default=40)
    session.add_argument("--interval", type=float, default=0.5)
    session.add_argument("--username", default=None)
    session.add_argument(
        "--password-env",
        default=None,
        help="Nombre de la variable de entorno que contiene la contraseña MQTT (evita exponerla en los argumentos del proceso)",
    )
    session.add_argument("--ca-file", default=None)
    session.add_argument("--host", default="127.0.0.1")
    session.add_argument("--window-seconds", type=int, default=5)
    session.add_argument("--tshark", default=None)
    session.add_argument("--root", default=str(ROOT), help=argparse.SUPPRESS)

    wifi = sub.add_parser("wifi-snapshot", help="Guarda el estado de la interfaz Wi-Fi de este Windows")
    wifi.add_argument("--output", default=str(ROOT / "data" / "raw" / "wifi-snapshot.txt"))
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "doctor":
            return _doctor()
        if args.command == "setup-broker":
            print(json.dumps(create_local_broker_files(args.root), indent=2, ensure_ascii=False))
        elif args.command == "simulate-data":
            df = generate_dataset(args.output, args.seed)
            print(f"Dataset generado: {args.output}")
            print(f"Filas: {len(df)}")
            print(df.groupby(["split", "scenario"]).size().to_string())
        elif args.command == "train":
            metadata = train_model(args.dataset, args.model)
            print(json.dumps(metadata, indent=2, ensure_ascii=False))
            print(f"Modelo guardado en: {args.model}")
        elif args.command == "evaluate":
            metrics = evaluate(args.dataset, args.model, args.output_dir)
            print(metrics.to_string(index=False, float_format=lambda value: f"{value:.2f}"))
            print(f"Evidencias guardadas en: {args.output_dir}")
        elif args.command == "resumption-lab":
            res = record_resumption_session(args.interface, args.output, args.cafile, args.username, args.rounds)
            print(json.dumps(res, indent=2, ensure_ascii=False))
        elif args.command == "evaluate-real-holdout":
            print(json.dumps(run_real_holdout(Path(args.dev), Path(args.test), Path(args.output_dir)), indent=2, ensure_ascii=False))
        elif args.command == "evaluate-external":
            print(json.dumps(run_external(Path(args.data_dir), Path(args.output_dir), args.kind, args.quantile, variant=args.variant), indent=2, ensure_ascii=False))
        elif args.command == "evaluate-flow":
            print(json.dumps(run_flow_eval(ROOT, Path(args.output_dir), args.quantile), indent=2, ensure_ascii=False))
        elif args.command == "watch":
            n = run_watch(args.interface, args.window_seconds, args.windows, Path(args.log))
            print(f"Alertas emitidas: {n}")
        elif args.command == "wifi-survey":
            nets, summ = run_survey(args.output)
            print(json.dumps(summ, indent=2, ensure_ascii=False))
        elif args.command == "record-batch":
            ports = [int(x) for x in args.ports.split(",")]
            print(json.dumps(run_batch(args.interface, args.username, args.ca_file, Path(args.plan), ROOT, ports, args.benign_per_port, args.a1_per_port), indent=2))
        elif args.command == "build-real-dataset":
            print(json.dumps(build_real_dataset(ROOT, Path(args.plan), Path(args.output_dir)), indent=2, ensure_ascii=False))
        elif args.command == "analyze":
            print(json.dumps(run_agent(Path(args.raw_dir), Path(args.features), Path(args.output_dir), Path(args.wifi_snapshot), Path(args.wifi_survey), Path(args.lan_scan),
                                       live_features=args.live_features,
                                       flow_model_path=Path(args.flow_model) if args.flow_model else None), ensure_ascii=False))
            print(f"Informe en: {args.output_dir}")
        elif args.command == "devices":
            rows = []
            for f in sorted(Path(args.raw_dir).rglob("*.pcapng")):
                rows += build_device_table(f)
            out = Path(args.output)
            out.parent.mkdir(parents=True, exist_ok=True)
            pd.DataFrame(rows).to_csv(out, index=False, encoding="utf-8-sig")
            print(f"{len(rows)} registros de cliente/dispositivo guardados en: {out}")
        elif args.command == "wifi80211":
            res = analyze_80211(Path(args.input))
            if res is None:
                raise ValueError("La captura no contiene tramas 802.11 (enlace 105 o radiotap 127).")
            for f in wifi80211_findings(res):
                print(f"[{f.severity}] {f.title} :: {f.evidence}")
            print(json.dumps({"redes": len(res["networks"]), "tramas_80211": res["frames_80211"], "sae": res["sae"]}, ensure_ascii=False))
        elif args.command == "lan-scan":
            if not args.yes_own_network:
                raise ValueError("Este comando es activo: añade --yes-own-network solo si la red es tuya.")
            hosts = read_arp_table()
            results = scan_hosts(hosts, probe_anonymous=args.probe_anonymous, ssdp=ssdp_discover() if args.ssdp else None)
            out = Path(args.output)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")
            fnd = lan_findings(results)
            with_ports = sum(1 for r in results if r["open_ports"])
            print(f"Equipos en la tabla ARP: {len(hosts)}; con puertos MQTT abiertos: {with_ports}; hallazgos: {len(fnd)}")
            print(f"Resultado guardado en: {out} (contiene IP y MAC de tu red: no lo publiques)")
        elif args.command == "evaluate-real-rules":
            data = pd.read_csv(args.dataset)
            if "behavior_label" not in data.columns:
                raise ValueError("El dataset debe contener behavior_label.")
            labels = pd.to_numeric(data["behavior_label"], errors="coerce")
            if labels.isna().any() or not set(labels.astype(int).unique()).issubset({0, 1}):
                raise ValueError("behavior_label debe contener únicamente valores 0 y 1.")
            data["behavior_label"] = labels.astype(int)
            scored = evaluate_real_rules(data)
            y_true = scored["behavior_label"].to_numpy(dtype=int)
            y_pred = scored["rule_alert"].to_numpy(dtype=int)
            tp = int(((y_true == 1) & (y_pred == 1)).sum())
            tn = int(((y_true == 0) & (y_pred == 0)).sum())
            fp = int(((y_true == 0) & (y_pred == 1)).sum())
            fn = int(((y_true == 1) & (y_pred == 0)).sum())
            precision = tp / (tp + fp) if tp + fp else None
            recall = tp / (tp + fn) if tp + fn else None
            f1_denominator = 2 * tp + fp + fn
            f1 = (2 * tp / f1_denominator) if f1_denominator else None
            accuracy = (tp + tn) / len(scored) if len(scored) else None
            fpr = fp / (fp + tn) if fp + tn else None
            summary = {
                "observations": int(len(scored)),
                "true_positives": tp,
                "true_negatives": tn,
                "false_positives": fp,
                "false_negatives": fn,
                "precision_pct": precision * 100 if precision is not None else None,
                "recall_pct": recall * 100 if recall is not None else None,
                "f1_pct": f1 * 100 if f1 is not None else None,
                "accuracy_pct": accuracy * 100 if accuracy is not None else None,
                "fpr_pct": fpr * 100 if fpr is not None else None,
                "thresholds": DEFAULT_THRESHOLDS,
                "evaluation_scope": "Evaluacion de reglas fijas sobre el conjunto suministrado.",
                "warning": (
                    "Las metricas describen unicamente las observaciones del conjunto "
                    "suministrado. Para considerarlas una evaluacion independiente, "
                    "las capturas deben estar separadas de las utilizadas para definir "
                    "los umbrales. Estos resultados no demuestran generalizacion fuera "
                    "de las condiciones del laboratorio."
                ),
            }
            output_dir = Path(args.output_dir)
            output_dir.mkdir(parents=True, exist_ok=True)
            scored.to_csv(output_dir / "scored_sessions.csv", index=False, encoding="utf-8-sig")
            (output_dir / "metrics.json").write_text(
                json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8"
            )
            print(json.dumps(summary, indent=2, ensure_ascii=False))
            print(f"Resultados guardados en: {output_dir}")
        elif args.command == "demo":
            data = pd.read_csv(args.dataset)
            test = data[data["split"] == "test"].head(args.limit).copy()
            artifact = load_artifact(args.model)
            scored = score_events(test, artifact)
            columns = ["event_id", "scenario", "hybrid_alert", "hybrid_severity", "hybrid_reasons"]
            print(scored[columns].to_string(index=False))
        elif args.command == "mqtt-publish":
            publish_demo(args.host, args.port, args.count, args.interval, args.tls, args.ca_file, args.username, args.password)
        elif args.command == "capture":
            if args.list_interfaces:
                print(list_interfaces(args.tshark))
            elif args.interface is None:
                raise ValueError("Indique --interface o utilice --list-interfaces")
            else:
                print(f"Captura guardada en: {capture_mqtt(args.interface, args.output, args.duration, args.tshark, args.all_traffic)}")
        elif args.command == "summarize-pcap":
            print(summarize_capture(args.input, args.tshark))
        elif args.command == "extract-pcap":
            manifest = extract_pcap(args.input, args.output_dir, args.window_seconds, args.tshark)
            print(json.dumps(manifest, indent=2, ensure_ascii=False))
        elif args.command == "record-session":
            session_password = None
            if args.password_env:
                session_password = os.environ.get(args.password_env)
                if not session_password:
                    raise ValueError(
                        f"No se encontró una contraseña no vacía en la variable de entorno '{args.password_env}'. "
                        "Vuelva a introducir la contraseña en la interfaz y repita la prueba."
                    )
            session = record_benign_session(
                interface=args.interface,
                port=args.port,
                count=args.count,
                interval=args.interval,
                username=args.username,
                password=session_password,
                ca_file=args.ca_file,
                host=args.host,
                window_seconds=args.window_seconds,
                tshark_path=args.tshark,
                root=args.root,
            )
            print(json.dumps(session, indent=2, ensure_ascii=False))
        elif args.command == "wifi-snapshot":
            print(f"Instantánea guardada en: {save_wifi_snapshot(args.output)}")
        return 0
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

