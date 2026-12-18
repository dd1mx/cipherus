"""Milestone 011: Windows supervisor deployment scripts validation (dry-run only, never installs a task)."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest


pytestmark = pytest.mark.skipif(os.name != "nt", reason="Windows Task Scheduler/PowerShell scripts are Windows-specific")


def test_all_m011_supervisor_powershell_scripts_parse_and_dry_run_emits_approval_blocked_evidence(tmp_path):
    scripts = [
        "scripts/install_windows_scheduled_task.ps1",
        "scripts/uninstall_windows_scheduled_task.ps1",
        "scripts/windows_task_status.ps1",
        "scripts/run_supervisor.ps1",
    ]
    ps = "; ".join(
        f"$t=$null; $e=$null; [System.Management.Automation.Language.Parser]::ParseFile('{Path(s).resolve()}', [ref]$t, [ref]$e) | Out-Null; if ($e.Count -gt 0) {{ Write-Error 'parse error in {s}'; exit 1 }}"
        for s in scripts
    ) + "; Write-Output 'PARSE_OK'"
    parsed = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True, timeout=60)
    assert parsed.returncode == 0, parsed.stderr[-500:]
    assert "PARSE_OK" in parsed.stdout

    supervisor_config = tmp_path / "supervisor.json"
    supervisor_config.write_text(json.dumps({
        "runtime_config": str(tmp_path / "runtime.json"),
        "state_dir": str(tmp_path / "supervisor-state"),
        "max_restarts": 3,
        "restart_window_seconds": 300,
    }), encoding="utf-8")
    evidence_path = tmp_path / "installation-evidence.json"
    task_name = "CIPHERUS-Scheduler-M011-DryRun-Test-DoNotInstall"
    result = subprocess.run(
        [
            "powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "scripts/install_windows_scheduled_task.ps1",
            "-SupervisorConfig", str(supervisor_config), "-TaskName", task_name,
            "-DryRun", "-EvidencePath", str(evidence_path),
        ],
        capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 0, result.stderr[-500:]
    evidence = json.loads(evidence_path.read_text(encoding="utf-8-sig"))
    assert evidence["evidence_schema"] == "cipherus-supervisor-installation-evidence-m011-v1"
    assert evidence["task_name"] == task_name
    assert evidence["installed"] is False and evidence["dry_run"] is True
    assert evidence["lifecycle_verified"] is False
    assert evidence["status"] == "NOT_INSTALLED_DRY_RUN"
    assert "EXPLICIT_USER_APPROVAL_REQUIRED_FOR_INSTALLATION" in evidence["blocked"]
    assert evidence["working_directory"] and evidence["python_executable"]
    assert evidence["secrets_in_task_arguments"] is False and evidence["payment_rebroadcast"] is False
    assert evidence["fail_closed"] is True
    # Dry-run must not have registered the task.
    query = subprocess.run(
        ["powershell", "-NoProfile", "-Command", f"try {{ Get-ScheduledTask -TaskName '{task_name}' -ErrorAction Stop | Out-Null; Write-Output 'INSTALLED' }} catch {{ Write-Output 'NOT_INSTALLED' }}"],
        capture_output=True, text=True, timeout=60,
    )
    assert "NOT_INSTALLED" in query.stdout
    # Uninstall dry-run on a non-existent task is harmless and reports NOT_FOUND.
    uninstall_evidence = tmp_path / "uninstall-evidence.json"
    uninstalled = subprocess.run(
        [
            "powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "scripts/uninstall_windows_scheduled_task.ps1",
            "-TaskName", task_name, "-DryRun", "-EvidencePath", str(uninstall_evidence),
        ],
        capture_output=True, text=True, timeout=60,
    )
    assert uninstalled.returncode == 0, uninstalled.stderr[-500:]
    uninstall_data = json.loads(uninstall_evidence.read_text(encoding="utf-8-sig"))
    assert uninstall_data["task_existed"] is False and uninstall_data["uninstalled"] is False and uninstall_data["status"] == "NOT_FOUND"
