"""Hallazgos de seguridad, severidad y explicaciones en lenguaje natural.

Las explicaciones son plantillas deterministas en español (no un LLM):
cada hallazgo cita la evidencia observada y declara lo que NO se pudo verificar.
"""
from __future__ import annotations

from dataclasses import dataclass, asdict

SEVERITY_ORDER = {"CRITICA": 0, "ALTA": 1, "MEDIA": 2, "BAJA": 3, "INFO": 4}

CATALOG = {
    "MQTT_PLAINTEXT_NO_AUTH": dict(
        severity="CRITICA", cwe="CWE-319 / CWE-306",
        title="MQTT sin cifrado ni autenticación",
        why=("El broker acepta conexiones sin TLS y sin credenciales. Cualquiera con acceso a la red "
             "puede leer los temas y mensajes, y publicar o suscribirse libremente."),
        fix="Habilitar TLS (puerto 8883), exigir usuario/contraseña o certificado de cliente y aplicar ACL por tema."),
    "MQTT_CREDENTIALS_IN_CLEAR": dict(
        severity="ALTA", cwe="CWE-319",
        title="Credenciales MQTT enviadas sin cifrar",
        why=("El paquete CONNECT incluye usuario y contraseña, pero el canal no usa TLS. Un observador en la "
             "red podría capturar las credenciales y reutilizarlas."),
        fix="Mover el servicio a TLS y rotar las credenciales que hayan viajado en claro."),
    "TLS_LEGACY_VERSION": dict(
        severity="MEDIA", cwe="CWE-327",
        title="Versión de TLS anterior a 1.3 negociada",
        why="Se negoció una versión anterior a TLS 1.3, con menos garantías de seguridad.",
        fix="Forzar TLS 1.3 como mínimo cuando los dispositivos lo permitan."),
    "TLS_RESUMPTION_OBSERVED": dict(
        severity="ALTA", cwe="CWE-287",
        title="Reanudación de sesión TLS 1.3 observada (relacionada con CVE-2026-34873)",
        why=("Un ClientHello ofrece pre_shared_key, es decir, intenta reanudar una sesión. La CVE-2026-34873 "
             "(CVSS 9.1) afecta a Mbed TLS justamente en ese flujo y permite suplantar al cliente. "
             "Esto es solo una condición necesaria: no demuestra que el servidor use Mbed TLS ni que sea vulnerable."),
        fix="Inventariar la versión de Mbed TLS del servidor/dispositivo y aplicar el parche del aviso de seguridad."),
    "TLS_NO_RESUMPTION": dict(
        severity="INFO", cwe="",
        title="TLS 1.3 negociado sin reanudación de sesión",
        why=("El handshake observado usó TLS 1.3 completo y ningún ClientHello ofreció pre_shared_key; "
             "por tanto, la condición de reanudación asociada a CVE-2026-34873 no se observó en esta captura."),
        fix="Repetir la observación con clientes que reanuden sesión (p. ej. reconexiones con tickets)."),
    "BEHAVIOR_HIGH_PUBLISH_FREQUENCY": dict(
        severity="MEDIA", cwe="CWE-770",
        title="Frecuencia de publicación anormalmente alta",
        why="La tasa de publicación supera el umbral del laboratorio; puede indicar inundación o un cliente defectuoso.",
        fix="Aplicar límites de tasa por cliente en el broker y revisar el dispositivo emisor."),
    "BEHAVIOR_SHORT_CONNECTIONS": dict(
        severity="MEDIA", cwe="CWE-307",
        title="Conexiones MQTT cortas y repetidas",
        why=("Se observan muchas conexiones de corta duración por minuto, patrón compatible con reconexiones "
             "forzadas, sondeo de credenciales o dispositivos inestables."),
        fix="Revisar los registros del broker y limitar reconexiones por cliente."),
    "WIFI_OPEN": dict(
        severity="CRITICA", cwe="CWE-319",
        title="Red Wi-Fi abierta (sin cifrado)",
        why="La interfaz está conectada a una red sin autenticación ni cifrado; todo el tráfico no protegido por TLS es legible por cualquier equipo cercano.",
        fix="Usar WPA3-Personal (o al menos WPA2-AES) con una contraseña robusta."),
    "WIFI_WEP": dict(
        severity="CRITICA", cwe="CWE-327",
        title="Wi-Fi con WEP",
        why="WEP puede romperse en minutos con herramientas públicas; no ofrece protección real.",
        fix="Migrar a WPA3-Personal o WPA2-AES."),
    "WIFI_WPA_TKIP": dict(
        severity="ALTA", cwe="CWE-327",
        title="Wi-Fi con WPA/TKIP (cifrado obsoleto)",
        why="WPA con TKIP está deprecado y tiene ataques conocidos de inyección y descifrado parcial.",
        fix="Cambiar a WPA2-AES/CCMP o WPA3."),
    "WIFI_WPA2": dict(
        severity="MEDIA", cwe="CWE-326",
        title="Wi-Fi con WPA2-Personal",
        why=("WPA2-Personal depende de una clave precompartida que puede atacarse sin conexión si se captura el handshake "
             "y la contraseña es débil; WPA3 (SAE) reduce ese riesgo."),
        fix="Usar WPA3-Personal si el router y los dispositivos lo soportan; en su defecto, una contraseña larga y aleatoria."),
    "WIFI_WPA3": dict(
        severity="INFO", cwe="",
        title="Wi-Fi con WPA3",
        why=("La interfaz del equipo usa WPA3. Esto describe solo el enlace de este PC; no valida el handshake SAE ni "
             "otros dispositivos del hotspot, y la literatura reporta ataques de degradación en modo transición [1]."),
        fix="Verificar que el router no tenga activado el modo de transición WPA2/WPA3 si no es necesario."),
    "WIFI_UNKNOWN": dict(
        severity="INFO", cwe="",
        title="Postura Wi-Fi no determinada",
        why="No se pudo interpretar la autenticación reportada por Windows.",
        fix="Revisar manualmente la instantánea."),
    "WIFI_SSID_AUTH_MISMATCH": dict(
        severity="MEDIA", cwe="CWE-290",
        title="Mismo SSID anunciado con autenticaciones distintas",
        why=("El mismo nombre de red aparece con niveles de autenticación diferentes. Puede deberse al modo de transición "
             "WPA2/WPA3 (que permite ataques de degradación [1]) o a un punto de acceso falso. Es una heurística: "
             "no confirma un ataque ni distingue entre ambas causas."),
        fix="Revisar el router: desactivar el modo de transición si no es necesario y confirmar que todos los BSSID son propios."),
    "MQTT_GENERIC_CLIENT_ID": dict(
        severity="MEDIA", cwe="CWE-340",
        title="Identificador de cliente MQTT genérico o predecible",
        why=("El client_id observado es corto o genérico. En MQTT, dos clientes con el mismo client_id se desplazan entre sí "
             "en el broker, de modo que un identificador predecible facilita que otro cliente lo adopte para expulsar al "
             "dispositivo legítimo. Es una heurística sobre el texto del identificador: no demuestra suplantación ni que "
             "el broker permita reutilizarlo."),
        fix="Usar identificadores únicos y aleatorios por dispositivo y vincularlos al usuario mediante ACL en el broker."),
    "LAN_MQTT_PLAINTEXT_PORT_OPEN": dict(
        severity="ALTA", cwe="CWE-319",
        title="Puerto MQTT sin cifrar abierto en un equipo de la red",
        why=("Un equipo de la red acepta conexiones en un puerto habitual de MQTT sin TLS. Si es un broker MQTT, los mensajes "
             "y las credenciales viajarían en claro. Solo se verificó que el puerto acepta conexiones: no se confirmó el "
             "servicio ni su configuración."),
        fix="Deshabilitar el puerto sin TLS y exponer MQTT únicamente por el puerto con TLS (8883)."),
    "LAN_MQTT_ANONYMOUS_ACCEPTED": dict(
        severity="CRITICA", cwe="CWE-306",
        title="Broker MQTT de la red acepta clientes anónimos",
        why=("Se envió un CONNECT sin usuario ni contraseña y el servicio respondió con aceptación. Cualquier equipo de la red "
             "podría conectarse, leer temas y publicar sin autenticarse."),
        fix="Desactivar el acceso anónimo en el broker y exigir credenciales o certificados de cliente."),
    "LAN_MQTT_TLS_PORT_OPEN": dict(
        severity="INFO", cwe="",
        title="Puerto MQTT sobre TLS abierto en un equipo de la red",
        why=("Un equipo de la red acepta conexiones en el puerto habitual de MQTT con TLS. Solo se registró la versión y la suite "
             "negociadas; no se evaluó el certificado ni la política de autenticación del broker."),
        fix="Verificar certificado, versión mínima de TLS y autenticación de clientes en el broker."),
    "AP80211_OPEN": dict(
        severity="CRITICA", cwe="CWE-319",
        title="Punto de acceso anunciado sin cifrado (tramas 802.11)",
        why=("Las tramas de gestión anuncian una red sin autenticación ni cifrado: el tráfico no protegido por TLS sería legible "
             "por cualquier equipo cercano. Se basa en lo que el AP anuncia; no se probó la asociación."),
        fix="Activar WPA3-Personal (o al menos WPA2-AES) con una contraseña robusta."),
    "AP80211_WEP": dict(
        severity="CRITICA", cwe="CWE-327",
        title="Punto de acceso anunciado con WEP (tramas 802.11)",
        why="El AP anuncia privacidad sin elemento RSN ni WPA, compatible con WEP, que puede romperse en minutos con herramientas públicas.",
        fix="Migrar a WPA3-Personal o WPA2-AES."),
    "AP80211_WPA_TKIP": dict(
        severity="ALTA", cwe="CWE-327",
        title="Punto de acceso anunciado con WPA/TKIP (tramas 802.11)",
        why="El AP solo ofrece TKIP, un cifrado deprecado con ataques conocidos de inyección y descifrado parcial.",
        fix="Cambiar a WPA2-AES/CCMP o WPA3."),
    "AP80211_WPA2": dict(
        severity="MEDIA", cwe="CWE-326",
        title="Punto de acceso anunciado con WPA2-Personal (tramas 802.11)",
        why=("El AP anuncia autenticación por clave precompartida (PSK), que puede atacarse sin conexión si se captura el handshake "
             "y la contraseña es débil; WPA3 (SAE) reduce ese riesgo. No se evaluó la fortaleza de la contraseña."),
        fix="Usar WPA3-Personal si el router y los dispositivos lo soportan; en su defecto, una contraseña larga y aleatoria."),
    "AP80211_WPA3_TRANSITION": dict(
        severity="MEDIA", cwe="CWE-757",
        title="Punto de acceso en modo transición WPA2/WPA3 (tramas 802.11)",
        why=("El AP anuncia a la vez PSK y SAE. La literatura reporta ataques de degradación contra este modo [1]. Es una condición "
             "anunciada: no confirma que el AP o un cliente sean vulnerables a la degradación."),
        fix="Desactivar el modo de transición cuando todos los dispositivos soporten WPA3."),
    "AP80211_WPA3": dict(
        severity="INFO", cwe="",
        title="Punto de acceso anunciado solo con WPA3-SAE (tramas 802.11)",
        why=("El AP anuncia únicamente SAE. Esto describe lo anunciado; no valida el intercambio SAE ni la fortaleza de la contraseña, "
             "y no cubre dispositivos que no se hayan capturado."),
        fix="Mantener firmware actualizado y contraseña robusta."),
    "AP80211_PMF_NOT_REQUIRED": dict(
        severity="MEDIA", cwe="CWE-345",
        title="Tramas de gestión protegidas (PMF) no obligatorias",
        why=("El AP no exige PMF, por lo que las tramas de gestión (p. ej. desautenticación) no están autenticadas y pueden "
             "falsificarse. Es una condición anunciada: no demuestra que se haya intentado ningún ataque."),
        fix="Activar PMF como obligatorio (o al menos disponible) en el router."),
    "AP80211_SAE_OBSERVED": dict(
        severity="INFO", cwe="",
        title="Tramas de autenticación SAE observadas",
        why=("La captura contiene intercambios de autenticación SAE (commit/confirm). Se cuentan las tramas y los códigos de estado; "
             "no se evalúa la corrección criptográfica del intercambio."),
        fix="Contrastar los códigos de estado anómalos con los registros del AP si se sospecha de abuso."),
    "FLOW_ANOMALY_TIMING": dict(
        severity="MEDIA", cwe="CWE-400",
        title="Conexión TCP con temporización anómala (modelo de anomalías)",
        why=("Isolation Forest, entrenado solo con conexiones benignas del laboratorio, marcó conexiones cuya duración, "
             "intervalo entre paquetes o tasa de paquetes se aleja del rango normal (ráfagas de publicación o conexiones "
             "muy cortas y repetidas). Es una desviación estadística: no prueba un ataque ni una intención maliciosa, y "
             "depende del tráfico de referencia."),
        fix="Revisar el dispositivo o proceso que genera esas conexiones, aplicar límites de tasa/conexiones en el broker y contrastar con las reglas de comportamiento."),
    "CVE_2025_66442_NOT_ASSESSABLE": dict(
        severity="INFO", cwe="CWE-385",
        title="CVE-2025-66442 no evaluable desde el tráfico",
        why=("Es un canal lateral de temporización inducido por el compilador en el código de Mbed TLS. Solo se "
             "puede verificar inspeccionando la versión/compilación del binario y midiendo tiempos de descifrado "
             "en el dispositivo; el tráfico capturado no lo revela."),
        fix="Verificar versión y banderas de compilación de Mbed TLS en el dispositivo real."),
}


@dataclass
class Finding:
    capture: str
    finding_id: str
    severity: str
    cwe: str
    title: str
    evidence: str
    explanation: str
    recommendation: str
    status: str = "observado"

    def as_dict(self):
        return asdict(self)


def make_finding(capture: str, finding_id: str, evidence: str, status: str = "observado") -> Finding:
    c = CATALOG[finding_id]
    return Finding(capture, finding_id, c["severity"], c["cwe"], c["title"], evidence,
                   c["why"], c["fix"], status)


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (SEVERITY_ORDER[f.severity], f.capture))
