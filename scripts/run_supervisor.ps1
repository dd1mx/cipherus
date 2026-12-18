<#
.SYNOPSIS
  Wrapper used by Windows Task Scheduler (or manually) to run the CIPHERUS supervisor
  with explicit interpreter, working directory and optional protected env file.
.DESCRIPTION
  Loads KEY=VALUE lines from an owner-only env file into the process environment
  without printing values, then runs `python -m cipherus.supervisor --config ... run`.
  Never stores secrets in task arguments. A failed hardened startup returns nonzero
  and the supervisor exits with a visible incident (no silent downgrade).
#>
param(
    [Parameter(Mandatory = $true)][string]$SupervisorConfig,
    [Parameter(Mandatory = $true)][string]$PythonExecutable,
    [string]$ProjectRoot = "",
    [string]$EnvFile = ""
)

$ErrorActionPreference = "Stop"
if (-not $ProjectRoot) { $ProjectRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path }
if (-not (Test-Path -LiteralPath $SupervisorConfig)) { throw "Supervisor config not found: $SupervisorConfig" }
if (-not (Test-Path -LiteralPath $PythonExecutable)) { throw "Python executable not found: $PythonExecutable" }
if ($EnvFile) {
    if (-not (Test-Path -LiteralPath $EnvFile)) { throw "Environment file not found: $EnvFile" }
    foreach ($raw in Get-Content -LiteralPath $EnvFile) {
        $line = $raw.Trim()
        if (-not $line -or $line.StartsWith("#") -or -not $line.Contains("=")) { continue }
        $idx = $line.IndexOf("=")
        $key = $line.Substring(0, $idx).Trim()
        $value = $line.Substring($idx + 1).Trim().Trim('"').Trim("'")
        if ($key -notmatch '^[A-Za-z_][A-Za-z0-9_]*$') { throw "Invalid environment variable name in environment file" }
        Set-Item -Path ("Env:" + $key) -Value $value
    }
}
Set-Location -LiteralPath $ProjectRoot
& $PythonExecutable -m cipherus.supervisor --config $SupervisorConfig run
exit $LASTEXITCODE
