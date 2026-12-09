# SPDX-License-Identifier: BUSL-1.1

# One foreground Actions step grants one phase of the same supervised installer.
# The worker holds the listening socket and the live service across all phases.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Phase,
    [string]$EvidenceDirectory = (Join-Path $env:RUNNER_TEMP 'windows-msi-lifecycle')
)

$ErrorActionPreference = 'Stop'
$phases = @('prepare-state', '01-install-prior', '02-scm-stop-start', '03-repair-prior', '03-verify-repair',
    '04-upgrade-current', '04-verify-current', '05-downgrade-refused', '06-resume-simulation', '07-uninstall-current','07-verify-removal')
$index = [Array]::IndexOf($phases, $Phase)
if ($index -lt 0) { throw "Unknown installer phase: $Phase" }

$pidFile = Join-Path $EvidenceDirectory 'worker-pid.txt'
if ($index -eq 0) {
    # A retry must never accept grants or a success receipt from another run.
    New-Item -ItemType Directory -Path $EvidenceDirectory | Out-Null
    $python = if ($IsWindows) { 'python' } else { 'python3' }
    $workerArguments = @((Get-Process -Id $PID).Path, '-NoProfile', '-NonInteractive', '-File',
        (Join-Path $PSScriptRoot 'windows-msi-lifecycle.ps1'),
        '-PriorMsi', (Resolve-Path 'dist/prior/trstctl-agent-prior.msi').Path,
        '-CurrentMsi', (Resolve-Path 'dist/trstctl-agent.msi').Path,
        '-CurrentExe', (Resolve-Path 'dist/trstctl-agent.exe').Path,
        '-EvidenceDirectory', $EvidenceDirectory, '-Mode', 'worker')
    & $python (Join-Path $PSScriptRoot 'windows-msi-start-worker.py') $EvidenceDirectory @workerArguments
    if ($LASTEXITCODE -ne 0) { throw "Could not start the installer worker (exit $LASTEXITCODE)" }
} elseif (-not [IO.File]::Exists((Join-Path $EvidenceDirectory "ready-$Phase"))) {
    throw "The preceding installer phase did not reach $Phase"
}

$workerId = [int][IO.File]::ReadAllText($pidFile)
$resultPath = Join-Path $EvidenceDirectory 'worker-result.txt'
$next = if ($index + 1 -lt $phases.Count) { Join-Path $EvidenceDirectory ('ready-' + $phases[$index + 1]) }
[IO.File]::WriteAllText((Join-Path $EvidenceDirectory "allow-$Phase"), '')
$clock = [Diagnostics.Stopwatch]::StartNew()
$last = ''
while ($clock.Elapsed.TotalMinutes -lt 15) {
    $checkpoint = Get-Content -LiteralPath (Join-Path $EvidenceDirectory 'checkpoint.txt') -Tail 1 -ErrorAction SilentlyContinue
    if ($checkpoint -and $checkpoint -ne $last) {
        Write-Host "::notice::Installer checkpoint: $checkpoint"
        $last = $checkpoint
    }
    if ($next -and [IO.File]::Exists($next)) { return }
    if ([IO.File]::Exists($resultPath)) {
        if (-not $next -and [IO.File]::ReadAllText($resultPath) -eq 'passed') { return }
        throw "Installer worker ended before $Phase finished. Inspect worker.log and watchdog.txt."
    }
    if (-not (Get-Process -Id $workerId -ErrorAction SilentlyContinue) -and -not [IO.File]::Exists($resultPath)) {
        throw "Installer worker exited without a terminal receipt during $Phase"
    }
    Start-Sleep -Milliseconds 250
}
throw "Installer phase $Phase did not return within the lifecycle deadline. Last checkpoint: $last"
