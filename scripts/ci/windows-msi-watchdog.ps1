# SPDX-License-Identifier: BUSL-1.1

[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ScriptPath,
    [Parameter(Mandatory)][string[]]$ScriptArguments,
    [Parameter(Mandatory)][string]$EvidenceDirectory,
    [ValidateRange(1, 900)][int]$TimeoutSeconds = 900
)

$ErrorActionPreference = 'Stop'

function Get-InstallerCheckpoint {
    $stage = Get-Content -LiteralPath (Join-Path $EvidenceDirectory 'progress.log') -Tail 1 -ErrorAction SilentlyContinue
    if ($stage -match ' (\d{2}-[a-z-]+)$') {
        $logPath = Join-Path $EvidenceDirectory ($Matches[1] + '.log')
        # Publish only an action identifier. MSI log lines can also hold paths
        # and property values that have no place in a public workflow notice.
        $actions = @(Get-Content -LiteralPath $logPath -Tail 256 -ErrorAction SilentlyContinue |
            Select-String -CaseSensitive -Pattern '^Action start \d{1,2}:\d{2}:\d{2}: ([A-Za-z_][A-Za-z0-9_.]*)\.$')
        if ($actions.Count) { return "$stage (last MSI action: $($actions[-1].Matches[0].Groups[1].Value))" }
    }
    return $stage
}

$start = [Diagnostics.ProcessStartInfo]::new()
$start.FileName = (Get-Process -Id $PID).Path
$start.UseShellExecute = $false
# Descendants must not inherit the Actions runner's output pipe. A leftover
# installer helper holding it open would keep the step alive after pwsh exits.
$start.RedirectStandardOutput = $true
$start.RedirectStandardError = $true
foreach ($argument in (@('-NoProfile', '-NonInteractive', '-File', $ScriptPath) + $ScriptArguments)) {
    $start.ArgumentList.Add($argument)
}

$process = [Diagnostics.Process]::Start($start)
try {
    $stdout = $process.StandardOutput.ReadToEndAsync()
    $stderr = $process.StandardError.ReadToEndAsync()
    $lastStage = ''
    $checkpointBase = Join-Path $EvidenceDirectory 'checkpoint.txt'
    $checkpointPath = $checkpointBase
    $revision = 0
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $budgetMs = $TimeoutSeconds * 1000
    while ($true) {
        $remaining = $budgetMs - [int]$clock.ElapsedMilliseconds
        if ($process.WaitForExit([Math]::Clamp($remaining, 0, 500))) { break }
        # ReadToEndAsync delivers its result at EOF. Forward the current stage
        # now so the runner can publish it while the installer is still working.
        $stage = Get-InstallerCheckpoint
        if ($stage -and $stage -ne $lastStage) {
            # Windows can refuse to replace an open destination even when the
            # observer shares deletion. Publish each complete checkpoint once.
            while ([IO.File]::Exists($checkpointPath)) {
                $revision++
                $checkpointPath = $checkpointBase + ('.{0:D6}' -f $revision)
            }
            $temp = Join-Path $EvidenceDirectory 'checkpoint.tmp'
            [IO.File]::WriteAllText($temp, $stage)
            [IO.File]::Move($temp, $checkpointPath)
            $lastStage = $stage
            Write-Host "::notice::Installer checkpoint: $lastStage"
        }
        if ($clock.ElapsedMilliseconds -lt $budgetMs) { continue }
        $receipt = "Installer deadline exceeded after $TimeoutSeconds seconds. PID $($process.Id). Last stage: $lastStage"
        Set-Content -LiteralPath (Join-Path $EvidenceDirectory 'watchdog.txt') -Value $receipt
        throw $receipt
    }
    $drained = [Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($stdout, $stderr), 3000)
    if (-not $drained) { throw "Installer exited with code $($process.ExitCode) but a descendant retained its output pipe" }
    if ($stdout.Result) { Write-Host $stdout.Result.TrimEnd() }
    if ($stderr.Result) { Write-Host $stderr.Result.TrimEnd() }
    if ($process.ExitCode -ne 0) { throw "Installer lifecycle failed with exit code $($process.ExitCode)" }
} finally {
    try {
        # A supervision error also ends this run. A detached installer must
        # not advance phases after the watchdog has recorded a failure.
        if (-not $process.HasExited) {
            $process.Kill($true)
            if (-not $process.WaitForExit(3000)) { throw 'Installer process did not exit after termination' }
        }
    } finally { $process.Dispose() }
}
