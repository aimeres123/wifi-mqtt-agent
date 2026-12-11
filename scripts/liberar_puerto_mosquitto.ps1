[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet(1883, 1884, 8883)]
    [int]$Port,

    [Parameter(Mandatory = $true)]
    [ValidateRange(1, 2147483647)]
    [int]$ExpectedPid,

    [Parameter(Mandatory = $true)]
    [string]$ExpectedExe
)

$ErrorActionPreference = 'Stop'
$ProjectRoot = Split-Path -Parent $PSScriptRoot
$LogDir = Join-Path $ProjectRoot '.streamlit_runtime\logs'
$LogFile = Join-Path $LogDir 'liberar-puerto-mosquitto.log'
New-Item -ItemType Directory -Force -Path $LogDir | Out-Null

function Write-Log([string]$Message) {
    $line = "[{0}] {1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Message
    Add-Content -LiteralPath $LogFile -Value $line -Encoding UTF8
}

function Normalize-Exe([string]$Path) {
    return [System.IO.Path]::GetFullPath($Path).TrimEnd('\').ToLowerInvariant()
}

try {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Este script debe ejecutarse con autorización de administrador.'
    }

    # Revalidación estricta: el PID esperado debe seguir escuchando en el puerto.
    $listener = Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue |
        Where-Object { [int]$_.OwningProcess -eq $ExpectedPid } | Select-Object -First 1
    if (-not $listener) {
        Write-Log "No se encontró el PID $ExpectedPid escuchando en $Port; puede haberse liberado ya. No se detuvo nada."
        exit 0
    }

    $processInfo = Get-CimInstance -ClassName Win32_Process -Filter "ProcessId = $ExpectedPid"
    if (-not $processInfo -or $processInfo.Name -ine 'mosquitto.exe' -or -not $processInfo.ExecutablePath) {
        throw "El PID $ExpectedPid ya no corresponde a mosquitto.exe. No se detuvo nada."
    }
    if ((Normalize-Exe $processInfo.ExecutablePath) -ne (Normalize-Exe $ExpectedExe)) {
        throw 'La ruta del ejecutable cambió desde la inspección. No se detuvo nada.'
    }

    $service = Get-CimInstance -ClassName Win32_Service |
        Where-Object { [int]$_.ProcessId -eq $ExpectedPid } | Select-Object -First 1
    if ($service) {
        if ($service.Name -notmatch 'mosquitto' -and $service.DisplayName -notmatch 'mosquitto') {
            throw "El proceso pertenece al servicio '$($service.Name)', que no está identificado como Mosquitto. No se detuvo nada."
        }
        Write-Log "Deteniendo servicio Mosquitto '$($service.Name)' (PID $ExpectedPid) en puerto $Port."
        Set-Service -Name $service.Name -StartupType Manual
        try {
            Stop-Service -Name $service.Name -Force
        }
        catch {
            Write-Log "Stop-Service no terminó el servicio; se intentará detener el PID ya validado: $($_.Exception.Message)"
            Stop-Process -Id $ExpectedPid -Force
        }
        Write-Log "Servicio '$($service.Name)' detenido y configurado en inicio Manual."
    }
    else {
        # Solo se termina el proceso exacto que el usuario confirmó en Streamlit.
        Write-Log "Deteniendo proceso Mosquitto independiente PID $ExpectedPid en puerto $Port."
        Stop-Process -Id $ExpectedPid -Force
    }

    $deadline = (Get-Date).AddSeconds(8)
    do {
        Start-Sleep -Milliseconds 250
        $remaining = Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue
    } while ($remaining -and (Get-Date) -lt $deadline)

    $remaining = Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue
    if ($remaining) {
        $owners = ($remaining | Select-Object -ExpandProperty OwningProcess -Unique) -join ', '
        throw "El puerto $Port continúa ocupado (PID(s): $owners). Revisa el registro y no se detendrán esos procesos adicionales."
    }

    Write-Log "Puerto $Port liberado correctamente."
    exit 0
}
catch {
    Write-Log "ERROR: $($_.Exception.Message)"
    exit 1
}
