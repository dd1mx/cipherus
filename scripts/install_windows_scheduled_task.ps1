<#
.SYNOPSIS
  Register a per-user Windows Scheduled Task that starts the CIPHERUS hardened scheduler
  supervisor at logon (automatically after reboot when the user logs in).

.DESCRIPTION
  Requires explicit operator approval. Use -DryRun to validate and emit planned
  configuration evidence without modifying Task Scheduler. No secrets are placed in task
  arguments; optional -EnvFile points to an owner-only KEY=VALUE file loaded at runtime by
  scripts/run_supervisor.ps1 (never printed/logged). The supervisor itself enforces
  fail-closed hardened startup, bounded restarts, graceful stop and visible startup
  incidents. No payment operation is executed or rebroadcast by this task.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts\install_windows_scheduled_task.ps1 `
    -SupervisorConfig C:\cipherus\config\supervisor.json -TaskName CIPHERUS-Scheduler-Supervisor `
    -EnvFile C:\cipherus\config\supervisor.env -DryRun -EvidencePath C:\cipherus\evidence\supervisor-installation-m011.json
#>
param(
    [Parameter(Mandatory = $true)][string]$SupervisorConfig,
    [string]$TaskName = "CIPHERUS-Scheduler-Supervisor",
    [string]$PythonExecutable = "",
    [string]$ProjectRoot = "",
    [string]$EnvFile = "",
    [string]$EvidencePath = "",
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
if (-not (Test-Path -LiteralPath $SupervisorConfig)) { throw "Supervisor config not found: $SupervisorConfig" }
$config = Get-Content -Raw -LiteralPath $SupervisorConfig | ConvertFrom-Json
if (-not $ProjectRoot) { $ProjectRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path }
$ProjectRoot = (Resolve-Path -LiteralPath $ProjectRoot).Path
if (-not $PythonExecutable) {
    $candidate = Join-Path $ProjectRoot ".venv\Scripts\python.exe"
    if (Test-Path -LiteralPath $candidate) { $PythonExecutable = $candidate } else { $PythonExecutable = (Get-Command python).Source }
}
if (-not (Test-Path -LiteralPath $PythonExecutable)) { throw "Python executable not found: $PythonExecutable" }
$PythonExecutable = (Resolve-Path -LiteralPath $PythonExecutable).Path
if ($EnvFile -and -not (Test-Path -LiteralPath $EnvFile)) { throw "Environment file not found: $EnvFile" }
$wrapper = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "run_supervisor.ps1")).Path

$taskArguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$wrapper`" -SupervisorConfig `"$SupervisorConfig`" -PythonExecutable `"$PythonExecutable`" -ProjectRoot `"$ProjectRoot`""
if ($EnvFile) { $taskArguments += " -EnvFile `"$EnvFile`"" }

$now = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
$evidence = [ordered]@{
    evidence_schema   = "cipherus-supervisor-installation-evidence-m011-v1"
    generated_at      = $now
    task_name         = $TaskName
    installed         = $false
    lifecycle_verified = $false
    dry_run           = [bool]$DryRun
    status            = "NOT_INSTALLED_DRY_RUN"
    blocked           = @("EXPLICIT_USER_APPROVAL_REQUIRED_FOR_INSTALLATION")
    task_action       = "powershell.exe"
    task_arguments    = $taskArguments
    python_executable = $PythonExecutable
    project_root      = $ProjectRoot
    working_directory = $ProjectRoot
    supervisor_config = (Resolve-Path -LiteralPath $SupervisorConfig).Path
    env_file_configured = [bool]$EnvFile
    env_file_path     = if ($EnvFile) { (Resolve-Path -LiteralPath $EnvFile).Path } else { $null }
    trigger           = "AtLogOn (current user; starts automatically after reboot/logon)"
    user              = $env:USERNAME
    run_level         = "Limited (non-elevated)"
    restart_policy    = "Supervisor bounded restarts + Task Scheduler RestartCount=3 RestartInterval=1m; failed hardened startup is not auto-restarted"
    health_status_command = "python -m cipherus supervisor --config <supervisor.json> status"
    stop_command      = "python -m cipherus supervisor --config <supervisor.json> stop"
    secrets_in_task_arguments = $false
    payment_rebroadcast = $false
    fail_closed       = $true
    evidence_source   = "scripts/install_windows_scheduled_task.ps1"
}

if ($DryRun) {
    if ($EvidencePath) {
        $dir = Split-Path -Parent $EvidencePath
        if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        [System.IO.File]::WriteAllText($EvidencePath, ($evidence | ConvertTo-Json -Depth 6), (New-Object System.Text.UTF8Encoding($false)))
    }
    $evidence | ConvertTo-Json -Depth 6
    return
}

$action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument $taskArguments -WorkingDirectory $ProjectRoot
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew
$principal = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel Limited
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Description "CIPHERUS hardened checkpoint scheduler supervisor (fail-closed startup; bounded restarts)" -Force | Out-Null
$task = Get-ScheduledTask -TaskName $TaskName
$info = Get-ScheduledTaskInfo -TaskName $TaskName
$evidence.installed = $true
$evidence.status = "INSTALLED"
$evidence.blocked = @()
$evidence.registered_at = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
$evidence.task_state = [string]$task.State
$evidence.last_run_time = if ($info.LastRunTime) { $info.LastRunTime.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ") } else { $null }
$evidence.last_task_result = $info.LastTaskResult
$evidence.next_run_time = if ($info.NextRunTime) { $info.NextRunTime.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ") } else { $null }
$evidence.task_xml_sha256 = ""
if ($EvidencePath) {
    $dir = Split-Path -Parent $EvidencePath
    if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    [System.IO.File]::WriteAllText($EvidencePath, ($evidence | ConvertTo-Json -Depth 6), (New-Object System.Text.UTF8Encoding($false)))
}
$evidence | ConvertTo-Json -Depth 6
Write-Output "Registered scheduled task '$TaskName' for user $env:USERNAME. Start with: Start-ScheduledTask -TaskName '$TaskName'"
