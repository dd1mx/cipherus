<#
.SYNOPSIS
  Read-only Task Scheduler status for the CIPHERUS supervisor task.
.DESCRIPTION
  Does not start/stop/install anything. Use `python -m cipherus supervisor --config
  <supervisor.json> status` for worker/supervisor heartbeat and trust state.
#>
param([string]$TaskName = "CIPHERUS-Scheduler-Supervisor")

$ErrorActionPreference = "Stop"
$task = $null
try { $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop } catch { $task = $null }
if (-not $task) {
    [ordered]@{ ok = $false; task_name = $TaskName; installed = $false; state = "NOT_INSTALLED" } | ConvertTo-Json -Depth 5
    exit 1
}
$info = Get-ScheduledTaskInfo -TaskName $TaskName
$installed = $true
$state = [string]$task.State
$ok = $state -ne "Disabled"
[ordered]@{
    ok = $ok
    task_name = $TaskName
    installed = $installed
    state = $state
    last_run_time = if ($info.LastRunTime) { $info.LastRunTime.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ") } else { $null }
    next_run_time = if ($info.NextRunTime) { $info.NextRunTime.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ") } else { $null }
    last_task_result = $info.LastTaskResult
    note = "Task Scheduler state is not the same as supervisor heartbeat/trust state; use cipherus supervisor status for service health and deployment-readiness for trust/payment separation."
} | ConvertTo-Json -Depth 5
exit 0
