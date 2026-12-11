"""Preparación portable e idempotente de brokers Mosquitto locales y TLS."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import ipaddress

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


def _write_private_key(key, path: Path) -> None:
    path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )


def _public_key_bytes(key) -> bytes:
    return key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def _ensure_local_certificates(cert_dir: Path) -> tuple[Path, Path, Path, Path, str]:
    """Crea el juego TLS solo si no existe ninguno; nunca pisa claves existentes."""
    ca_key_path = cert_dir / "ca.key"
    ca_cert_path = cert_dir / "ca.crt"
    server_key_path = cert_dir / "server.key"
    server_cert_path = cert_dir / "server.crt"
    paths = [ca_key_path, ca_cert_path, server_key_path, server_cert_path]
    present = [path.is_file() for path in paths]

    if not any(present):
        ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        ca_name = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, "WiFi-MQTT Agent Local Test CA")
        ])
        now = datetime.now(timezone.utc)
        ca_cert = (
            x509.CertificateBuilder()
            .subject_name(ca_name)
            .issuer_name(ca_name)
            .public_key(ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=365))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .sign(ca_key, hashes.SHA256())
        )

        server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        server_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
        server_cert = (
            x509.CertificateBuilder()
            .subject_name(server_name)
            .issuer_name(ca_name)
            .public_key(server_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=90))
            .add_extension(
                x509.SubjectAlternativeName([
                    x509.DNSName("localhost"),
                    x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                ]),
                critical=False,
            )
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .sign(ca_key, hashes.SHA256())
        )

        _write_private_key(ca_key, ca_key_path)
        ca_cert_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
        _write_private_key(server_key, server_key_path)
        server_cert_path.write_bytes(server_cert.public_bytes(serialization.Encoding.PEM))
        status = "Certificados TLS nuevos creados."
    elif not all(present):
        missing = [path.name for path, exists in zip(paths, present) if not exists]
        found = [path.name for path, exists in zip(paths, present) if exists]
        raise RuntimeError(
            "El conjunto de certificados TLS está incompleto. "
            f"Encontrados: {', '.join(found)}. Faltan: {', '.join(missing)}. "
            "No se regeneraron claves para evitar invalidar certificados existentes. "
            "Restaura los archivos faltantes desde una copia de seguridad o mueve el juego "
            "incompleto fuera de certs/ antes de preparar un laboratorio nuevo."
        )
    else:
        # Verifica que los PEM existentes se puedan leer y que cada certificado
        # corresponda a su clave privada; si no, informa sin reemplazarlos.
        try:
            ca_key = serialization.load_pem_private_key(ca_key_path.read_bytes(), password=None)
            ca_cert = x509.load_pem_x509_certificate(ca_cert_path.read_bytes())
            server_key = serialization.load_pem_private_key(server_key_path.read_bytes(), password=None)
            server_cert = x509.load_pem_x509_certificate(server_cert_path.read_bytes())
        except Exception as exc:
            raise RuntimeError(
                "Hay certificados o claves TLS existentes que no se pueden leer. "
                "No se modificaron. Revisa certs/ o restaura una copia válida."
            ) from exc

        if _public_key_bytes(ca_key.public_key()) != _public_key_bytes(ca_cert.public_key()):
            raise RuntimeError("ca.key no corresponde a ca.crt; no se reemplazaron los archivos.")
        if _public_key_bytes(server_key.public_key()) != _public_key_bytes(server_cert.public_key()):
            raise RuntimeError("server.key no corresponde a server.crt; no se reemplazaron los archivos.")
        status = "Certificados TLS existentes verificados y conservados."

    return ca_key_path, ca_cert_path, server_key_path, server_cert_path, status


def _mosquitto_path(path: Path) -> str:
    """Ruta absoluta para Mosquitto, sin comillas literales."""
    # Mosquitto conf__parse_string() toma el resto completo de la línea como
    # valor (incluidos los espacios) y NO elimina comillas. Si se escriben
    # comillas aquí, se convierten en parte del nombre de archivo y el broker
    # intenta abrir literalmente: "C:/.../passwords.txt".
    # Las barras normales son válidas en Windows y los espacios se conservan.
    return path.resolve().as_posix()



def migrate_default_lab_acl(acl_path: str | Path) -> bool:
    """Migra el tópico de la ACL generada por versiones previas.

    Solo cambia el archivo cuando contiene tanto el comentario identificador
    de la ACL predeterminada como la regla exacta antigua. Las ACL personalizadas
    se conservan sin cambios.
    """
    path = Path(acl_path)
    if not path.is_file():
        return False
    content = path.read_text(encoding="utf-8", errors="replace")
    old_marker = "# ACL de laboratorio: el usuario solo puede publicar telemetría en su tópico."
    new_marker = "# ACL de laboratorio: el usuario solo puede publicar mensajes de prueba en su tópico."
    old_rule = "topic write lab/iot-demo-01/telemetry"
    new_rule = "topic write lab/iot-demo-01/test"
    if old_marker in content and old_rule in content:
        migrated = content.replace(old_marker, new_marker).replace(old_rule, new_rule)
        path.write_text(migrated, encoding="utf-8")
        return True
    return False

def create_local_broker_files(project_root: str | Path) -> dict:
    """Genera configuraciones apuntando al directorio actual del proyecto.

    La función es idempotente: actualiza los .conf para la ruta actual, pero
    conserva certificados, ACL y contraseñas existentes. Es seguro ejecutarla
    en cada inicio y después de mover/copiar la carpeta a otro PC.
    """
    root = Path(project_root).expanduser().resolve()
    cert_dir = root / "certs"
    broker_dir = root / "broker"
    cert_dir.mkdir(parents=True, exist_ok=True)
    broker_dir.mkdir(parents=True, exist_ok=True)

    ca_key_path, ca_cert_path, server_key_path, server_cert_path, cert_status = (
        _ensure_local_certificates(cert_dir)
    )

    acl_path = broker_dir / "acl.conf"
    if not acl_path.exists():
        acl_path.write_text(
            "# ACL de laboratorio: el usuario solo puede publicar mensajes de prueba en su tópico.\n"
            "user iot_lab\n"
            "topic write lab/iot-demo-01/test\n",
            encoding="utf-8",
        )

    acl_migrated = migrate_default_lab_acl(acl_path)

    password_path = _mosquitto_path(broker_dir / "passwords.txt")
    acl_file_path = _mosquitto_path(acl_path)
    ca_path = _mosquitto_path(ca_cert_path)
    cert_path = _mosquitto_path(server_cert_path)
    key_path = _mosquitto_path(server_key_path)

    # Las rutas absolutas se construyen en tiempo de ejecución desde project_root.
    # Ninguna configuración depende del usuario de Windows ni de dónde se descargó.
    insecure_conf = broker_dir / "mosquitto-local-insecure.conf"
    insecure_conf.write_text(
        "# LABORATORIO LOCAL: no usar en redes compartidas o producción.\n"
        "# Listener de referencia sin TLS ni autenticación. Solo localhost.\n"
        "listener 1883 127.0.0.1\n"
        "allow_anonymous true\n"
        "persistence false\n",
        encoding="utf-8",
    )

    auth_conf = broker_dir / "mosquitto-local-auth.conf"
    auth_conf.write_text(
        "# LABORATORIO LOCAL: autenticación MQTT sin TLS. Solo localhost.\n"
        "listener 1884 127.0.0.1\n"
        "allow_anonymous false\n"
        f'password_file {password_path}\n'
        f'acl_file {acl_file_path}\n'
        "persistence false\n",
        encoding="utf-8",
    )

    tls_conf = broker_dir / "mosquitto-local-tls.conf"
    tls_conf.write_text(
        "# LABORATORIO LOCAL: autenticación MQTT + TLS. Solo localhost.\n"
        "listener 8883 127.0.0.1\n"
        "allow_anonymous false\n"
        f'password_file {password_path}\n'
        f'acl_file {acl_file_path}\n'
        f'cafile {ca_path}\n'
        f'certfile {cert_path}\n'
        f'keyfile {key_path}\n'
        "tls_version tlsv1.2\n"
        "persistence false\n",
        encoding="utf-8",
    )

    return {
        "project_root": str(root),
        "insecure_config": str(insecure_conf),
        "auth_config": str(auth_conf),
        "tls_config": str(tls_conf),
        "acl_file": str(acl_path),
        "default_acl_migrated": acl_migrated,
        "password_file_to_create": str(broker_dir / "passwords.txt"),
        "ca_certificate": str(ca_cert_path),
        "certificate_status": cert_status,
        "warning": (
            "Todos los listeners están ligados a 127.0.0.1. Solo el puerto 1883 permite "
            "acceso anónimo; 1884 y 8883 exigen usuario y contraseña. "
            "Las configuraciones se actualizaron con la ruta actual del proyecto; "
            "las claves y contraseñas existentes se conservaron."
        ),
    }
