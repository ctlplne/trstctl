# SPDX-License-Identifier: BUSL-1.1

# One foreground Actions step grants one phase of the same supervised installer.
# The worker holds the listening socket and the live service across all phases.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Phase,
    [string]$EvidenceDirectory = (Join-Path $env:RUNNER_TEMP 'windows-msi-lifecycle'),
    [ValidateSet('service-stop', 'file-copy', 'service-start')][string]$RepairOperation
)

$ErrorActionPreference = 'Stop'
$phases = @('prepare-state', '01-install-prior', '02-scm-stop-start', '03-repair-prior', '03-verify-repair',
    '04-upgrade-current', '04-verify-current', '05-downgrade-refused', '06-resume-simulation', '07-uninstall-current', '07-verify-removal', '07-cleanup')
$index = [Array]::IndexOf($phases, $Phase)
if ($index -lt 0) { throw "Unknown installer phase: $Phase" }
if ($RepairOperation -and $Phase -ne '03-repair-prior') { throw 'A repair operation must observe the native repair phase' }

# Action start: StopServices schedules work. Only the installer server's
# execution record says it reached the stop, copy or start of this agent.
$repairPattern = switch ($RepairOperation) {
    'service-stop'  { 'ServiceControl\(,Name=trstctl-agent,Action=2,Wait=1[,)]' }
    'file-copy'     { 'FileCopy\([^\r\n]*,SourceCabKey=AgentExe,DestName=trstctl-agent\.exe[,)]' }
    'service-start' { 'ServiceControl\(,Name=trstctl-agent,Action=1,Wait=1[,)]' }
}
if ($repairPattern) {
    $repairPattern = '^MSI \(s\) \([0-9A-Fa-f]+:[0-9A-Fa-f]+\) \[[0-9:.]+\]: Executing op: ' + $repairPattern
    $repairLog = Join-Path $EvidenceDirectory '03-repair-prior.log'
}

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
$grant = Join-Path $EvidenceDirectory "allow-$Phase"
if (-not [IO.File]::Exists($grant)) { [IO.File]::WriteAllText($grant, '') }
# The three observations and the final wait share the original phase deadline.
$age = [DateTime]::UtcNow - [IO.File]::GetLastWriteTimeUtc($grant)
$budget = [TimeSpan]::FromMinutes(15) - [TimeSpan]::FromMilliseconds([Math]::Max(0, $age.TotalMilliseconds))
$clock = [Diagnostics.Stopwatch]::StartNew()
$last = ''
$checkpointPath = Join-Path $EvidenceDirectory 'checkpoint.txt'
while ($true) {
    $checkpoint = ''
    if ([IO.File]::Exists($checkpointPath)) {
        # Sharing delete lets the watchdog atomically replace this snapshot
        # on Windows even while this reader has the old file open.
        $stream = [IO.File]::Open($checkpointPath, 'Open', 'Read', [IO.FileShare]'Read, Delete')
        try {
            $reader = [IO.StreamReader]::new($stream)
            try { $checkpoint = $reader.ReadLine() } finally { $reader.Dispose() }
        } finally { $stream.Dispose() }
    }
    if ($checkpoint -and $checkpoint -ne $last) {
        Write-Host "::notice::Installer checkpoint: $checkpoint"
        $last = $checkpoint
    }
    # Check the terminal marker first. If a fast repair has just finished, the
    # following scan includes its last log writes. Emit only the operation name.
    $advanced = $next -and [IO.File]::Exists($next)
    if ($repairPattern -and [IO.File]::Exists($repairLog) -and
        (Select-String -LiteralPath $repairLog -Pattern $repairPattern -CaseSensitive -Quiet -ErrorAction SilentlyContinue)) {
        Write-Host "Native MSI repair reached $RepairOperation"
        return
    }
    if ($advanced) {
        if ($RepairOperation) { throw "Repair ended without the native $RepairOperation record" }
        return
    }
    if ([IO.File]::Exists($resultPath)) {
        if (-not $next -and [IO.File]::ReadAllText($resultPath) -eq 'passed') { return }
        throw "Installer worker ended before $Phase finished. Inspect worker.log and watchdog.txt."
    }
    if (-not (Get-Process -Id $workerId -ErrorAction SilentlyContinue) -and -not [IO.File]::Exists($resultPath)) {
        throw "Installer worker exited without a terminal receipt during $Phase"
    }
    if ($clock.Elapsed -ge $budget) { break }
    Start-Sleep -Milliseconds 250
}
throw "Installer phase $Phase did not return within the lifecycle deadline. Last checkpoint: $last"
