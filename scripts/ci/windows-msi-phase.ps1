# SPDX-License-Identifier: BUSL-1.1

# One foreground Actions step grants one phase of the same supervised installer.
# The worker holds the listening socket and the live service across all phases.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Phase,
    [string]$EvidenceDirectory = (Join-Path $env:RUNNER_TEMP 'windows-msi-lifecycle'),
    [ValidateSet('service-stop', 'service-exit', 'install-files', 'file-copy', 'service-start')][string]$RepairOperation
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
    { $_ -in @('service-stop', 'service-exit') } { 'ServiceControl\(,Name=trstctl-agent,Action=2,Wait=1[,)]' }
    'install-files' { 'ActionStart\(Name=InstallFiles[,)]' }
    'file-copy'     { 'FileCopy\([^\r\n]*,SourceCabKey=AgentExe,DestName=trstctl-agent\.exe[,)]' }
    'service-start' { 'ServiceControl\(,Name=trstctl-agent,Action=1,Wait=1[,)]' }
}
if ($repairPattern) {
    $repairPattern = '^MSI \(s\) \([0-9A-Fa-f]+:[0-9A-Fa-f]+\) \[[0-9:.]+\]: Executing op: ' + $repairPattern
    $repairLog = Join-Path $EvidenceDirectory '03-repair-prior.log'
}
if ($RepairOperation -eq 'service-exit') {
    $prior = Get-Content -LiteralPath (Join-Path $EvidenceDirectory '02-scm-stop-start.json') -Raw | ConvertFrom-Json -AsHashtable
    if ($prior['stage'] -ne '02-scm-stop-start' -or $prior['state'] -ne 'Running' -or
        [int]$prior['processId'] -le 0 -or [long]$prior['processStartUtcTicks'] -le 0) {
        throw 'The restarted service receipt is missing its process identity'
    }
}

function Test-PriorServiceExited {
    param([int]$ProcessId, [long]$StartedTicks)
    try { $process = [Diagnostics.Process]::GetProcessById($ProcessId) }
    catch [ArgumentException] { return $true } # The positive PID is no longer assigned.
    try {
        if ($process.HasExited) { return $true }
        try { $actual = $process.StartTime.ToUniversalTime().Ticks }
        catch {
            if ($process.HasExited) { return $true }
            throw
        }
        if ($actual -lt $StartedTicks) { throw 'The prior service receipt is newer than the live process' }
        # A later process with the same PID proves the prior process exited.
        return $actual -gt $StartedTicks
    } finally { $process.Dispose() }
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
# The repair observations and the final wait share the original phase deadline.
$age = [DateTime]::UtcNow - [IO.File]::GetLastWriteTimeUtc($grant)
$budget = [TimeSpan]::FromMinutes(15) - [TimeSpan]::FromMilliseconds([Math]::Max(0, $age.TotalMilliseconds))
$clock = [Diagnostics.Stopwatch]::StartNew()
$last = ''
$checkpointBase = Join-Path $EvidenceDirectory 'checkpoint.txt'
$checkpointPath = $checkpointBase
$revision = 0

# All repair observers share one grant. Catch-up and a slow read can consume
# the remaining budget, so recheck before accepting each type of receipt.
function Assert-MsiPhaseDeadline {
    if ($clock.Elapsed -ge $budget) {
        throw "Installer phase $Phase did not return within the lifecycle deadline. Last checkpoint: $last"
    }
}

while ($true) {
    Assert-MsiPhaseDeadline
    $checkpoint = ''
    # Follow only published names. A new foreground process catches up to
    # the latest revision, then probes just the next name on each poll.
    while ([IO.File]::Exists($checkpointPath)) {
        Assert-MsiPhaseDeadline
        $checkpoint = [IO.File]::ReadAllText($checkpointPath)
        $revision++
        $checkpointPath = $checkpointBase + ('.{0:D6}' -f $revision)
    }
    if ($checkpoint -and $checkpoint -ne $last) {
        Write-Host "::notice::Installer checkpoint: $checkpoint"
        $last = $checkpoint
    }
    # Check the terminal marker first. If a fast repair has just finished, the
    # following scan includes its last log writes. Emit only the operation name.
    $advanced = $next -and [IO.File]::Exists($next)
    if ($repairPattern -and [IO.File]::Exists($repairLog) -and
        (Select-String -LiteralPath $repairLog -Pattern $repairPattern -CaseSensitive -Quiet -ErrorAction SilentlyContinue) -and
        ($RepairOperation -ne 'service-exit' -or (Test-PriorServiceExited $prior.processId $prior.processStartUtcTicks))) {
        Assert-MsiPhaseDeadline
        Write-Host "Native MSI repair reached $RepairOperation"
        return
    }
    if ($advanced) {
        Assert-MsiPhaseDeadline
        if ($RepairOperation) { throw "Repair ended without the native $RepairOperation record" }
        return
    }
    if ([IO.File]::Exists($resultPath)) {
        if (-not $next -and [IO.File]::ReadAllText($resultPath) -eq 'passed') {
            Assert-MsiPhaseDeadline
            return
        }
        throw "Installer worker ended before $Phase finished. Inspect worker.log and watchdog.txt."
    }
    if (-not (Get-Process -Id $workerId -ErrorAction SilentlyContinue) -and -not [IO.File]::Exists($resultPath)) {
        throw "Installer worker exited without a terminal receipt during $Phase"
    }
    Assert-MsiPhaseDeadline
    Start-Sleep -Milliseconds 250
}
