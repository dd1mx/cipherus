<#
.SYNOPSIS
  Unregister the CIPHERUS supervisor Windows Scheduled Task (does not delete data/evidence).
.DESCRIPTION
  Stops the task if running, unregisters only the named task, and optionally records
  uninstallation evidence. Does not delete databases, logs, backups or historical evidence.
#>
param(
    [string]$TaskName = "CIPHERUS-Scheduler-Supervisor",
    [string]$EvidencePath = "",
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
$existing = $null
try { $existing = Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop } catch { $existing = $null }
$now = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
$evidence = [ordered]@{
    evidence_schema = "cipherus-supervisor-uninstallation-evidence-m011-v1"
    generated_at    = $now
    task_name       = $TaskName
    task_existed    = [bool]$existing
    uninstalled     = $false
    dry_run         = [bool]$DryRun
    status          = "NOT_FOUND" 
    evidence_source = "scripts/uninstall_windows_scheduled_task.ps1"
}
if (-not $existing) {
    if ($EvidencePath) { [System.IO.File]::WriteAllText($EvidencePath, ($evidence | ConvertTo-Json -Depth 5), (New-Object System.Text.UTF8Encoding($false))) }
    $evidence | ConvertTo-Json -Depth 5
    return
}
if ($DryRun) {
    $evidence.status = "WOULD_UNINSTALL_DRY_RUN"
    if ($EvidencePath) { [System.IO.File]::WriteAllText($EvidencePath, ($evidence | ConvertTo-Json -Depth 5), (New-Object System.Text.UTF8Encoding($false))) }
    $evidence | ConvertTo-Json -Depth 5
    return
}
try { Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue } catch {}
Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
$evidence.uninstalled = $true
$evidence.status = "UNINSTALLED"
if ($EvidencePath) {
    $dir = Split-Path -Parent $EvidencePath
    if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    [System.IO.File]::WriteAllText($EvidencePath, ($evidence | ConvertTo-Json -Depth 5), (New-Object System.Text.UTF8Encoding($false)))
}
$evidence | ConvertTo-Json -Depth 5
