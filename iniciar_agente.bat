@echo off
chcp 65001 >nul
setlocal EnableExtensions
cd /d "%~dp0"

echo ============================================================
echo             WiFi-MQTT Agent - Inicio local
echo ============================================================
echo.

if not exist "scripts\preparar_herramientas_windows.ps1" (
    echo [ERROR] No se encuentra scripts\preparar_herramientas_windows.ps1.
    echo Asegurate de haber extraido el proyecto completo y no solo este lanzador.
    pause
    exit /b 1
)

echo [1/5] Comprobando e instalando Python, Wireshark/Npcap y Mosquitto...
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\preparar_herramientas_windows.ps1"
if errorlevel 1 (
    echo.
    echo [ERROR] No se pudo preparar el entorno externo.
    echo Se muestran las ultimas lineas del registro para identificar la causa:
    if exist ".streamlit_runtime\preparacion_herramientas.log" (
        echo.
        powershell.exe -NoLogo -NoProfile -Command "Get-Content -LiteralPath '%CD%\.streamlit_runtime\preparacion_herramientas.log' -Tail 70"
    ) else (
        echo No se genero el registro. Comprueba permisos de escritura en la carpeta del proyecto.
    )
    echo.
    echo Puedes compartir el registro completo: .streamlit_runtime\preparacion_herramientas.log
    pause
    exit /b 1
)

echo.
echo [2/5] Comprobando Python...
set "PYLAUNCHER=py"
where py >nul 2>&1
if errorlevel 1 (
    if exist "%WINDIR%\py.exe" set "PYLAUNCHER=%WINDIR%\py.exe"
)
"%PYLAUNCHER%" -3.13 --version >nul 2>&1
if errorlevel 1 (
    echo [ERROR] No se encontro Python 3.13.17 ni el lanzador py.
    echo Ejecuta de nuevo el asistente y revisa .streamlit_runtime\preparacion_herramientas.log
    pause
    exit /b 1
)

rem Un .venv copiado de otro PC apunta a rutas de ese PC y no sirve: se recrea.
if exist ".venv\Scripts\python.exe" (
    ".venv\Scripts\python.exe" -c "import sys" >nul 2>&1
    if errorlevel 1 (
        echo El entorno .venv no es valido en este PC. Se recreara.
        rmdir /s /q ".venv"
    )
)

if not exist ".venv\Scripts\python.exe" (
    echo Creando entorno virtual .venv con Python 3.13.17...
    "%PYLAUNCHER%" -3.13 -m venv .venv
    if errorlevel 1 (
        echo No se pudo crear .venv. Instala Python 3.13 de 64 bits.
        pause
        exit /b 1
    )
)

call ".venv\Scripts\activate.bat"
if errorlevel 1 (
    echo No se pudo activar .venv.
    pause
    exit /b 1
)

echo.
echo [3/5] Instalando o verificando dependencias Python (incluido Streamlit)...
rem Se instalan las versiones exactas probadas, sin compilar nada.
python -c "import streamlit, pandas, numpy, sklearn, joblib, cryptography, psutil, matplotlib; import paho.mqtt" >nul 2>&1
if errorlevel 1 (
    python -m pip install --disable-pip-version-check --only-binary=:all: -r requirements-lock.txt
    if errorlevel 1 goto :python_error
)

rem El codigo se usa directamente desde src, sin instalarlo como paquete.
set "PYTHONPATH=%CD%\src"

echo.
echo [4/5] Preparando configuraciones MQTT locales sin reemplazar certificados existentes...
set "BROKER_FILES=broker\mosquitto-local-insecure.conf broker\mosquitto-local-auth.conf broker\mosquitto-local-tls.conf broker\acl.conf certs\ca.key certs\ca.crt certs\server.key certs\server.crt"
set "ARTIFACT_COUNT=0"
for %%F in (%BROKER_FILES%) do if exist "%%F" set /a ARTIFACT_COUNT+=1
if "%ARTIFACT_COUNT%"=="0" (
    python -m wifi_mqtt_agent setup-broker --root "%CD%"
    if errorlevel 1 goto :setup_error
) else if not "%ARTIFACT_COUNT%"=="8" (
    echo [AVISO] Hay archivos de broker/certificados parciales. No se reemplazaran para proteger claves existentes.
    echo Revisa broker\ y certs\ si AUTH/TLS no funcionan.
) else (
    echo Configuraciones y certificados existentes detectados; se conservaron sin cambios.
)

echo.
echo [5/5] Verificando herramientas y arrancando Streamlit local...
python -m wifi_mqtt_agent doctor
python -m streamlit run src/wifi_mqtt_agent/web_app.py --server.address 127.0.0.1 --server.port 8501 --server.headless true --browser.gatherUsageStats false
set APP_EXIT=%ERRORLEVEL%
echo.
echo La interfaz local se ha cerrado. Codigo: %APP_EXIT%
pause
exit /b %APP_EXIT%

:python_error
echo [ERROR] Fallo la instalacion de dependencias Python.
echo Revisa la conexion a internet y que el Python sea 3.13 de 64 bits.
pause
exit /b 1

:setup_error
echo [ERROR] No se pudieron preparar las configuraciones del broker.
pause
exit /b 1
