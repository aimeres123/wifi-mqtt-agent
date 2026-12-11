$ErrorActionPreference = "Stop"

Write-Host "[1/3] Generando dataset sintetico..."
python -m wifi_mqtt_agent simulate-data

Write-Host "[2/3] Entrenando Isolation Forest..."
python -m wifi_mqtt_agent train

Write-Host "[3/3] Evaluando detectores..."
python -m wifi_mqtt_agent evaluate

Write-Host "Pipeline terminado. Revise la carpeta results\."
