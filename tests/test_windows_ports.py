from __future__ import annotations

from pathlib import Path

import pytest

from wifi_mqtt_agent.windows_ports import is_mosquitto_executable, request_stop_mosquitto_listener


def test_only_mosquitto_executable_is_eligible_for_release() -> None:
    assert is_mosquitto_executable("mosquitto.exe", r"C:\Program Files\Mosquitto\mosquitto.exe")
    assert is_mosquitto_executable("MOSQUITTO.EXE", r"D:\Apps\mosquitto.exe")
    assert not is_mosquitto_executable("python.exe", r"C:\Python\python.exe")
    assert not is_mosquitto_executable("mosquitto.exe", r"C:\Apps\renamed.exe")
    assert not is_mosquitto_executable("my-mosquitto.exe", r"C:\Apps\my-mosquitto.exe")


def test_release_rejects_non_lab_port_before_any_windows_action(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="puertos de laboratorio"):
        request_stop_mosquitto_listener(
            port=22, expected_pid=123, expected_exe=r"C:\Program Files\Mosquitto\mosquitto.exe",
            project_root=tmp_path,
        )


def test_release_rejects_invalid_pid(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="PID"):
        request_stop_mosquitto_listener(
            port=1883, expected_pid=0, expected_exe=r"C:\Program Files\Mosquitto\mosquitto.exe",
            project_root=tmp_path,
        )


def test_powershell_script_revalidates_port_pid_and_executable_before_stopping(tmp_path: Path) -> None:
    project_root = Path(__file__).resolve().parents[1]
    script = (project_root / "scripts" / "liberar_puerto_mosquitto.ps1").read_text(encoding="utf-8")
    assert "Get-NetTCPConnection -State Listen -LocalPort $Port" in script
    assert "OwningProcess -eq $ExpectedPid" in script
    assert "-ine 'mosquitto.exe'" in script
    assert "Normalize-Exe $processInfo.ExecutablePath" in script
    assert "Normalize-Exe $ExpectedExe" in script
    assert "Set-Service -Name $service.Name -StartupType Manual" in script
    assert "Stop-Process -Id $ExpectedPid -Force" in script
    assert "taskkill /IM" not in script.casefold()
