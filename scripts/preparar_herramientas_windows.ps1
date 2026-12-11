[CmdletBinding()]
param(
    [switch]$OmitirWireshark,
    [switch]$OmitirMosquitto
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$ProjectRoot = Split-Path -Parent $PSScriptRoot
$CacheDir = Join-Path $ProjectRoot '.setup_cache'
$LogDir = Join-Path $ProjectRoot '.streamlit_runtime'
New-Item -ItemType Directory -Force -Path $CacheDir, $LogDir | Out-Null
$LogFile = Join-Path $LogDir 'preparacion_herramientas.log'
$script:TranscriptStarted = $false

# Python 3.13.17 es la última versión 3.13 que ofrece instalador binario para Windows.
# Python 3.13.18 se distribuye como código fuente y no tiene python-3.13.18-amd64.exe.
$PythonVersion = '3.13.17'
$WiresharkVersion = '4.6.10'
$MosquittoVersion = '2.1.4'
$PythonUrl = "https://www.python.org/ftp/python/$PythonVersion/python-$PythonVersion-amd64.exe"
$WiresharkUrl = "https://2.na.dl.wireshark.org/win64/Wireshark-$WiresharkVersion-x64.exe"
$WiresharkOldUrl = "https://www.wireshark.org/download/win64/all-versions/Wireshark-$WiresharkVersion-x64.exe"
$MosquittoUrl = "https://mosquitto.org/files/binary/win64/mosquitto-$MosquittoVersion-install-windows-x64.exe"

function Test-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-TsharkPath {
    $cmd = Get-Command tshark.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $paths = @(
        (Join-Path $env:ProgramFiles 'Wireshark\tshark.exe'),
        (Join-Path ${env:ProgramFiles(x86)} 'Wireshark\tshark.exe')
    )
    foreach ($path in $paths) { if ($path -and (Test-Path $path)) { return $path } }
    return $null
}

function Get-MosquittoPath {
    $cmd = Get-Command mosquitto.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $paths = @(
        (Join-Path $env:ProgramFiles 'Mosquitto\mosquitto.exe'),
        (Join-Path ${env:ProgramFiles(x86)} 'Mosquitto\mosquitto.exe')
    )
    foreach ($path in $paths) { if ($path -and (Test-Path $path)) { return $path } }
    return $null
}

function Get-MosquittoServiceInfo {
    # El instalador oficial puede registrar e iniciar un servicio Windows llamado
    # "mosquitto". El laboratorio, en cambio, necesita lanzar una instancia
    # independiente con los .conf del proyecto.
    try {
        $svc = Get-CimInstance -ClassName Win32_Service -Filter "Name='mosquitto'" -ErrorAction Stop
    } catch {
        return $null
    }
    if (!$svc) { return $null }

    $exe = $null
    $image = [string]$svc.PathName
    if ($image -match '^\s*"([^"]+?\.exe)"') {
        $exe = $Matches[1]
    } elseif ($image -match '^\s*(.+?\.exe)(?:\s|$)') {
        $exe = $Matches[1].Trim('"')
    }

    return [pscustomobject]@{
        Name = [string]$svc.Name
        State = [string]$svc.State
        StartMode = [string]$svc.StartMode
        PathName = $image
        Executable = $exe
    }
}

function Test-SameExecutablePath([string]$First, [string]$Second) {
    if ([string]::IsNullOrWhiteSpace($First) -or [string]::IsNullOrWhiteSpace($Second)) { return $false }
    try {
        $a = [System.IO.Path]::GetFullPath($First).TrimEnd('\')
        $b = [System.IO.Path]::GetFullPath($Second).TrimEnd('\')
        return $a.Equals($b, [StringComparison]::OrdinalIgnoreCase)
    } catch { return $false }
}

function Disable-MosquittoServiceForLab([string]$MosquittoExecutable, [bool]$InstalledByThisRun) {
    $info = Get-MosquittoServiceInfo
    if (!$info) {
        Write-Host 'No existe un servicio Windows de Mosquitto; el agente iniciará el broker como proceso local cuando se necesite.' -ForegroundColor Green
        return
    }

    if (!(Test-SameExecutablePath $info.Executable $MosquittoExecutable)) {
        Write-Warning "Existe un servicio Mosquitto que usa otro ejecutable/configuración: $($info.PathName). No se modificó por seguridad. Si ocupa 1883/1884/8883, deténlo manualmente desde services.msc."
        return
    }

    $needsStop = ($info.State -eq 'Running')
    $needsManual = ($info.StartMode -eq 'Auto')
    if (!$needsStop -and !$needsManual) {
        Write-Host "Servicio Mosquitto presente, pero no está ejecutándose automáticamente (estado: $($info.State), inicio: $($info.StartMode))." -ForegroundColor Green
        return
    }

    if ($InstalledByThisRun) {
        $approve = $true
        Write-Host 'El instalador de Mosquitto ha creado su servicio de Windows. Se detendrá para que el agente pueda iniciar sus brokers de laboratorio con configuración propia.' -ForegroundColor Yellow
    } else {
        Write-Warning 'El servicio de Windows Mosquitto puede ocupar el puerto 1883 e impedir que el agente inicie su broker controlado.'
        $answer = Read-Host '¿Deseas detener ese servicio y cambiar su inicio automático a Manual? El agente lo ejecutará solo durante las pruebas (S/N)'
        $approve = ($answer -match '^(S|s|SI|si|SÍ|sí)$')
    }

    if (!$approve) {
        Write-Warning 'No se modificó el servicio Mosquitto. Si ocupa el puerto del perfil elegido, las pruebas no podrán iniciar el broker del laboratorio.'
        return
    }
    if (!(Test-Administrator)) {
        throw 'Para detener/cambiar el servicio Mosquitto se necesitan permisos de administrador. Vuelve a ejecutar iniciar_agente.bat y acepta el aviso de Windows.'
    }

    if ($needsStop) {
        Stop-Service -Name 'mosquitto' -Force -ErrorAction Stop
        $service = Get-Service -Name 'mosquitto' -ErrorAction Stop
        $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(20))
    }
    if ($needsManual) {
        Set-Service -Name 'mosquitto' -StartupType Manual -ErrorAction Stop
    }
    Write-Host 'Servicio Mosquitto detenido y configurado con inicio Manual. No se desinstaló; el agente iniciará instancias temporales con sus propias configuraciones.' -ForegroundColor Green
}

function Get-PyLauncherPath {
    $cmd = Get-Command py.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $paths = @(
        (Join-Path $env:WINDIR 'py.exe'),
        (Join-Path $env:ProgramFiles 'Python Launcher\py.exe'),
        (Join-Path $env:LOCALAPPDATA 'Programs\Python\Launcher\py.exe')
    )
    foreach ($path in $paths) { if ($path -and (Test-Path $path)) { return $path } }
    return $null
}

function Test-Python313Installed {
    $launcher = Get-PyLauncherPath
    if (!$launcher) { return $false }
    try {
        $versionText = & $launcher -3.13 --version 2>$null
        return ($LASTEXITCODE -eq 0 -and ("$versionText" -match '^Python 3\.13\.'))
    } catch { return $false }
}

function Test-NpcapInstalled {
    $driver = Join-Path $env:WINDIR 'System32\drivers\npcap.sys'
    if (Test-Path $driver) { return $true }
    $service = Get-Service -Name 'npcap' -ErrorAction SilentlyContinue
    return $null -ne $service
}

function Invoke-OfficialDownload([string]$Url, [string]$Destination) {
    Write-Host "Descargando desde el sitio oficial: $Url" -ForegroundColor Cyan
    if (Test-Path $Destination) { Remove-Item -Force $Destination }
    Invoke-WebRequest -Uri $Url -OutFile $Destination -UseBasicParsing
    if (!(Test-Path $Destination) -or (Get-Item $Destination).Length -lt 500KB) {
        throw "La descarga parece incompleta: $Destination"
    }
}

function Restart-Elevated {
    $script = $PSCommandPath
    $arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$script`""
    if ($OmitirWireshark) { $arguments += ' -OmitirWireshark' }
    if ($OmitirMosquitto) { $arguments += ' -OmitirMosquitto' }
    Write-Host 'Windows solicitará autorización para instalar controladores y programas del sistema.' -ForegroundColor Yellow
    $child = Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList $arguments -Wait -PassThru
    exit $child.ExitCode
}

try {
    if ($env:OS -ne 'Windows_NT') { throw 'Este instalador automático está preparado únicamente para Windows 10/11.' }
    if ([Environment]::Is64BitOperatingSystem -ne $true) { throw 'Se requiere Windows de 64 bits.' }

    $pythonLauncher = Get-PyLauncherPath
    $python313Installed = Test-Python313Installed
    $tshark = Get-TsharkPath
    $mosquitto = Get-MosquittoPath
    $needPython = !$python313Installed
    $needWireshark = (!$OmitirWireshark -and (!$tshark -or !(Test-NpcapInstalled)))
    $needMosquitto = (!$OmitirMosquitto -and !$mosquitto)
    $existingMosquittoService = Get-MosquittoServiceInfo
    $serviceUsesDetectedMosquitto = $false
    if ($existingMosquittoService -and $mosquitto) {
        $serviceUsesDetectedMosquitto = Test-SameExecutablePath $existingMosquittoService.Executable $mosquitto
    }
    $serviceNeedsAdjustment = ($serviceUsesDetectedMosquitto -and (
        $existingMosquittoService.State -eq 'Running' -or $existingMosquittoService.StartMode -eq 'Auto'
    ))

    if (($needPython -or $needWireshark -or $needMosquitto -or $serviceNeedsAdjustment) -and !(Test-Administrator)) {
        Restart-Elevated
    }

    # Abrir el transcript después de la elevación evita que el proceso padre y
    # el proceso administrativo intenten escribir simultáneamente en el mismo log.
    try {
        Start-Transcript -Path $LogFile -Append | Out-Null
        $script:TranscriptStarted = $true
    } catch {
        Write-Warning "No se pudo iniciar el transcript: $($_.Exception.Message)"
    }

    if ($needPython) {
        $installer = Join-Path $CacheDir "python-$PythonVersion-amd64.exe"
        Invoke-OfficialDownload $PythonUrl $installer
        $signature = Get-AuthenticodeSignature -FilePath $installer
        if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'Python Software Foundation') {
            throw "La firma digital del instalador de Python no es válida o no corresponde a Python Software Foundation. Estado: $($signature.Status)"
        }
        Write-Host "Instalando Python $PythonVersion y el lanzador py..." -ForegroundColor Cyan
        $pythonArgs = @(
            '/quiet', 'InstallAllUsers=1', 'PrependPath=1', 'Include_launcher=1',
            'InstallLauncherAllUsers=1', 'Include_pip=1', 'Include_test=0',
            'Include_doc=0', 'Shortcuts=0', '/norestart'
        )
        $proc = Start-Process -FilePath $installer -ArgumentList $pythonArgs -Wait -PassThru
        if ($proc.ExitCode -notin @(0, 3010)) { throw "El instalador de Python terminó con código $($proc.ExitCode)." }
        $pythonLauncher = Get-PyLauncherPath
        if (!$pythonLauncher) { throw 'Python se instaló, pero no se detectó py.exe. Cierra y vuelve a abrir la terminal antes de continuar.' }
        $versionText = & $pythonLauncher -3.13 --version 2>$null
        if ($LASTEXITCODE -ne 0 -or "$versionText" -notmatch '^Python 3\.13\.') { throw 'No se pudo validar Python 3.13 después de la instalación.' }
        Remove-Item -Force $installer -ErrorAction SilentlyContinue
        Write-Host "Python listo: $versionText" -ForegroundColor Green
    } else {
        $versionText = & $pythonLauncher -3.13 --version 2>$null
        Write-Host "Python disponible: $versionText" -ForegroundColor Green
    }

    if ($needWireshark) {
        Write-Host ''
        Write-Host "Se instalará Wireshark $WiresharkVersion. El instalador gráfico permite instalar Npcap, necesario para capturar tráfico en vivo." -ForegroundColor Yellow
        Write-Host 'Cuando aparezca el asistente:' -ForegroundColor Yellow
        Write-Host '  1. Conserva seleccionado Wireshark y TShark.'
        Write-Host '  2. Acepta instalar Npcap cuando se ofrezca.'
        Write-Host '  3. Acepta el controlador de Npcap en los avisos de Windows.'
        Write-Host '  4. Reinicia Windows si el instalador lo solicita.'
        $answer = Read-Host 'Pulsa S para abrir el instalador oficial, o cualquier otra tecla para cancelar'
        if ($answer -notmatch '^(S|s|SI|si|SÍ|sí)$') { throw 'Instalación de Wireshark cancelada por el usuario.' }

        $installer = Join-Path $CacheDir "Wireshark-$WiresharkVersion-x64.exe"
        try {
            Invoke-OfficialDownload $WiresharkUrl $installer
        } catch {
            Write-Host 'La dirección principal ya no tiene esta versión. Se prueba el archivo de versiones anteriores.' -ForegroundColor Yellow
            Invoke-OfficialDownload $WiresharkOldUrl $installer
        }
        $signature = Get-AuthenticodeSignature -FilePath $installer
        if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'Wireshark Foundation') {
            throw "La firma digital del instalador de Wireshark no es válida o no corresponde a Wireshark Foundation. Estado: $($signature.Status)"
        }
        $proc = Start-Process -FilePath $installer -Wait -PassThru
        if ($proc.ExitCode -notin @(0, 1, 2, 3010)) {
            throw "El instalador de Wireshark terminó con código $($proc.ExitCode)."
        }
        $tshark = Get-TsharkPath
        if (!$tshark) { throw 'No se detectó tshark.exe después de la instalación. Vuelve a ejecutar el asistente y asegúrate de dejar seleccionado el componente TShark.' }
        if (!(Test-NpcapInstalled)) {
            throw 'Wireshark/TShark quedó instalado, pero Npcap no aparece instalado. Vuelve a ejecutar el instalador de Wireshark y acepta instalar Npcap; sin Npcap no se puede capturar tráfico en vivo.'
        }
        Remove-Item -Force $installer -ErrorAction SilentlyContinue
        Write-Host "Wireshark/TShark y Npcap instalados: $tshark" -ForegroundColor Green
    } elseif (!$OmitirWireshark) {
        Write-Host "Wireshark/TShark y Npcap ya están instalados: $tshark" -ForegroundColor Green
    }

    $installedMosquittoThisRun = $false
    if ($needMosquitto) {
        $installer = Join-Path $CacheDir "mosquitto-$MosquittoVersion-install-windows-x64.exe"
        Invoke-OfficialDownload $MosquittoUrl $installer
        $signature = Get-AuthenticodeSignature -FilePath $installer
        if ($signature.Status -eq 'HashMismatch' -or $signature.Status -eq 'NotTrusted' -or $signature.Status -eq 'UnknownError') {
            throw "La validación de la firma del instalador Mosquitto devolvió $($signature.Status). Se cancela por seguridad."
        }
        if ($signature.Status -eq 'NotSigned') {
            Write-Warning 'El instalador de Windows descargado desde mosquitto.org no presenta firma Authenticode. La descarga se obtuvo directamente por HTTPS del sitio oficial del proyecto.'
        } elseif ($signature.Status -eq 'Valid') {
            Write-Host "Firma de Mosquitto: válida ($($signature.SignerCertificate.Subject))." -ForegroundColor Green
        }
        Write-Host "Instalando Eclipse Mosquitto $MosquittoVersion..." -ForegroundColor Cyan
        $proc = Start-Process -FilePath $installer -ArgumentList '/S' -Wait -PassThru
        if ($proc.ExitCode -ne 0) { throw "El instalador de Mosquitto terminó con código $($proc.ExitCode)." }
        $mosquitto = Get-MosquittoPath
        if (!$mosquitto) { throw 'Mosquitto no aparece después de la instalación. Comprueba la carpeta C:\Program Files\Mosquitto.' }
        $installedMosquittoThisRun = $true
        Remove-Item -Force $installer -ErrorAction SilentlyContinue
        Write-Host "Mosquitto instalado: $mosquitto" -ForegroundColor Green
    } elseif (!$OmitirMosquitto) {
        Write-Host "Mosquitto ya está instalado: $mosquitto" -ForegroundColor Green
    }

    if (!$OmitirMosquitto -and $mosquitto) {
        Disable-MosquittoServiceForLab -MosquittoExecutable $mosquitto -InstalledByThisRun $installedMosquittoThisRun
    }

    Write-Host ''
    Write-Host 'Comprobación de puertos del laboratorio (solo loopback):' -ForegroundColor Cyan
    foreach ($port in @(1883, 1884, 8883)) {
        $listener = Get-NetTCPConnection -State Listen -LocalPort $port -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($listener) {
            $owner = 'PID ' + $listener.OwningProcess
            try { $owner += ' · ' + (Get-Process -Id $listener.OwningProcess -ErrorAction Stop).ProcessName } catch { }
            Write-Warning "TCP $port está ocupado por $owner. No se cerrará ni modificará ese proceso."
        } else {
            Write-Host "TCP ${port}: libre" -ForegroundColor Green
        }
    }

    Write-Host ''
    Write-Host 'Preparación terminada. Python, Wireshark/TShark/Npcap y Mosquitto están listos o ya estaban instalados.' -ForegroundColor Green
    Write-Host 'No se han creado reglas de Windows Firewall ni se han abierto puertos a la LAN.'
    Write-Host 'Las pruebas locales usarán 127.0.0.1 y los puertos definidos por el proyecto: 1883, 1884 y 8883.'
    exit 0
}
catch {
    $errorText = "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] ERROR: $($_.Exception.Message)"
    Write-Host $errorText -ForegroundColor Red
    Write-Host "Registro: $LogFile" -ForegroundColor Yellow
    try { Add-Content -LiteralPath $LogFile -Value $errorText -Encoding UTF8 } catch { }
    try { Add-Content -LiteralPath $LogFile -Value ($_ | Out-String) -Encoding UTF8 } catch { }
    exit 1
}
finally {
    if ($script:TranscriptStarted) {
        try { Stop-Transcript | Out-Null } catch { }
    }
}
