# WiFi-MQTT Agent

Agente que monitorea una red doméstica y detecta riesgos de autenticación y cifrado en dispositivos IoT que usan Wi-Fi y MQTT. Proyecto de Redes de Computadores, Universidad Nacional de Colombia.

## Cómo ejecutarlo

Requisitos: Windows 10 u 11 de 64 bits, conexión a internet y permisos de administrador la primera vez.

1. Descomprime el proyecto en una carpeta.
2. Haz doble clic en `iniciar_agente.bat`.
3. Si es la primera vez, el lanzador instala lo que falte: Python 3.13, Wireshark con Npcap y Mosquitto. Al instalar Wireshark, acepta instalar Npcap.
4. Espera a que se abra la interfaz en el navegador, en `http://127.0.0.1:8501`.

Las siguientes veces no se vuelve a descargar nada; el lanzador solo verifica y abre la interfaz.

Si algo falla, el detalle queda en `.streamlit_runtime\preparacion_herramientas.log`.

## Cómo funciona

1. **Laboratorio local.** Mosquitto levanta tres brokers MQTT en `127.0.0.1`:
   - 1883: sin autenticación ni cifrado.
   - 1884: con usuario y contraseña, sin cifrado.
   - 8883: con usuario, contraseña y TLS.
2. **Tráfico de prueba.** Un cliente Python simula un dispositivo IoT que publica mensajes en el broker.
3. **Captura.** TShark con Npcap captura ese tráfico en el adaptador de loopback.
4. **Extracción.** De cada captura se extraen características por paquete, por ventana de tiempo y por conexión.
5. **Detección.** Un motor híbrido combina reglas de seguridad con un modelo Isolation Forest:
   - Las reglas detectan condiciones concretas, como MQTT sin TLS o credenciales enviadas en texto plano.
   - Isolation Forest detecta comportamiento que se desvía de lo normal, como publicaciones demasiado frecuentes o conexiones muy cortas.
6. **Reporte.** Cada hallazgo se entrega con su evidencia, una explicación y una recomendación.

## Interfaz

La pestaña **Prueba rápida** es el punto de partida. Tiene tres botones, uno por perfil: OPEN, AUTH y TLS. Al presionar uno, el agente hace todo solo:

1. Detecta el adaptador de loopback de Npcap.
2. Arranca el broker del perfil elegido y cierra el anterior si estaba abierto.
3. Captura el tráfico mientras envía los mensajes de prueba. Por defecto son 20 mensajes cada 500 ms, pero puedes cambiar el intervalo y la cantidad antes de pulsar el botón.
4. Analiza la captura y muestra los hallazgos con su severidad, explicación y recomendación.

Para ver la alerta de frecuencia alta, baja el intervalo a unos 50 ms y sube la cantidad a 40 o más. La regla se dispara cuando hay más de 300 mensajes por minuto en una ventana de 5 s y menos de 150 ms entre mensajes. Con 500 ms no se dispara. En TLS los mensajes van cifrados, así que esa regla no los ve y en su lugar puede marcar el modelo de anomalías por la temporización.

Mientras corre, la consola muestra cada comando que se ejecuta y su salida, igual que en una terminal. Para AUTH y TLS se usa el usuario `iot_lab` con la contraseña de laboratorio `laboratorio-mqtt`.

La pestaña **Resultados del proyecto** resume los resultados finales: hallazgos por severidad con su explicación, la comparación entre reglas e Isolation Forest, el detector por conexión y la descarga del informe.

El interruptor **Herramientas avanzadas** de la barra lateral añade cuatro páginas al mismo menú, ordenadas por tarea:

1. **Preparar el laboratorio**: muestra las herramientas instaladas, los puertos 1883, 1884 y 8883, y permite iniciar o detener el broker Mosquitto.
2. **Capturar y analizar**: cuatro pasos en orden. Datos de este PC (estado Wi-Fi, redes visibles y reconocimiento de la red local), captura o importación de archivos PCAPNG, ejecución del agente y revisión de hallazgos. Incluye una pestaña de ayuda.
3. **Evaluar los modelos**: evaluación del Isolation Forest por conexión y del conjunto sintético con reglas, Isolation Forest e híbrido.
4. **Archivos e informes**: abre y descarga los informes, tablas y gráficos de todas las ejecuciones.

Al apagar el interruptor el menú vuelve a mostrar solo Prueba rápida y Resultados del proyecto.

### Prueba con un dispositivo externo

La pestaña **Dispositivo externo** permite usar un celular como dispositivo IoT real:

1. **Abrir broker y puerto 1883:** arranca un broker sin contraseña que escucha en la red de la casa y abre ese puerto en el firewall solo para equipos de la misma red. Windows pide confirmación.
2. En el celular, con una app como IoT MQTT Panel, conectarse a la IP del PC que muestra la página, puerto 1883, y publicar en `lab/celular`.
3. **Iniciar captura y análisis:** captura en la tarjeta de red mientras se publica desde el celular y luego analiza. Con **Captura libre** se guarda todo el tráfico, no solo MQTT, para revisarlo en Wireshark.
4. **Cerrar broker y puerto** al terminar. Si cierras la ventana sin hacerlo, el broker sin contraseña y la regla del firewall siguen activos. Para quitarlos, abre de nuevo la interfaz y presiona ese botón, o elimina la regla MQTT laboratorio WiFi-MQTT Agent en el Firewall de Windows y detén Mosquitto desde el Administrador de tareas.


### Ejecutarlo desde una terminal

Desde la carpeta del proyecto, en PowerShell:

```powershell
.venv\Scripts\activate
$env:PYTHONPATH = "src"
python -m wifi_mqtt_agent capture --list-interfaces
python -m wifi_mqtt_agent record-session --interface N --port 1883 --count 20
python -m wifi_mqtt_agent analyze --raw-dir data\raw\sessions
```

`N` es el número del adaptador de loopback que muestra el tercer comando. Para el comando `record-session` el broker de ese puerto debe estar abierto.

## Resultados principales

Sobre el conjunto de prueba sintético de 240 eventos:

| Detector | Precisión | Exhaustividad | F1 |
|---|---|---|---|
| Solo reglas | 87,0 % | 78,3 % | 82,5 % |
| Solo Isolation Forest | 42,0 % | 48,3 % | 45,0 % |
| Sistema híbrido | 85,3 % | 96,7 % | 90,6 % |

El análisis de las capturas reales produjo 76 hallazgos, todos con evidencia y explicación válidas.

Los resultados completos están en `results/`, y el reporte del agente en `results/agent/agent_report.md`.

## Vulnerabilidades de referencia

- **CVE-2026-34873:** autenticación, por reanudación de sesión en TLS 1.3 en Mbed TLS.
- **CVE-2025-66442:** cifrado, por diferencias de tiempo introducidas por el compilador en Mbed TLS.

Mbed TLS es la librería que ESP-IDF usa tanto para WPA-Enterprise como para MQTT sobre TLS, por lo que una falla afecta ambos canales.

## Limitaciones

1. La Prueba rápida captura en el loopback de un solo PC. La prueba con dispositivo externo captura en la tarjeta de red de ese PC, pero solo ve el tráfico que entra y sale de él. Ninguna observa tramas Wi-Fi 802.11 ni la autenticación WPA2 o WPA3 de otros dispositivos.
2. No se usaron dispositivos IoT físicos. La página Dispositivo externo permite probar con un celular que ejecuta una app MQTT.
3. El conjunto de 720 eventos es sintético, y la variable de reconexiones Wi-Fi también.
4. El agente no explota ni confirma las CVE: detecta las condiciones de riesgo asociadas. Una anomalía no prueba por sí sola un ataque.

## Estructura

```text
broker/      Configuración de los brokers Mosquitto
certs/       Certificados TLS del laboratorio
config/      Configuración del agente
data/raw/    Capturas PCAPNG originales
data/processed/  Características extraídas y dataset
models/      Modelos entrenados
results/     Métricas, gráficas y reportes
scripts/     Instalación de herramientas en Windows
src/wifi_mqtt_agent/  Código del agente
tests/       Pruebas automáticas
```

Los certificados y contraseñas incluidos son solo del laboratorio local y no deben usarse en otro entorno.
