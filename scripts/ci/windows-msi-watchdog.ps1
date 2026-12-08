# SPDX-License-Identifier: BUSL-1.1

[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ScriptPath,
    [Parameter(Mandatory)][string[]]$ScriptArguments,
    [Parameter(Mandatory)][string]$EvidenceDirectory,
    [ValidateRange(1, 900)][int]$TimeoutSeconds = 900
)

$ErrorActionPreference = 'Stop'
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
    if (-not $process.WaitForExit($TimeoutSeconds * 1000)) {
        $lastStage = Get-Content -LiteralPath (Join-Path $EvidenceDirectory 'progress.log') -Tail 1 -ErrorAction SilentlyContinue
        $receipt = "Installer deadline exceeded after $TimeoutSeconds seconds. PID $($process.Id). Last stage: $lastStage"
        Set-Content -LiteralPath (Join-Path $EvidenceDirectory 'watchdog.txt') -Value $receipt
        # Terminate only this invocation and its descendants. Never ask the SCM
        # or WMI for diagnostics here: either may be the service that is stuck.
        if (-not $process.HasExited) { $process.Kill($true) }
        throw $receipt
    }
    $drained = [Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($stdout, $stderr), 3000)
    if (-not $drained) { throw "Installer exited with code $($process.ExitCode) but a descendant retained its output pipe" }
    if ($stdout.Result) { Write-Host $stdout.Result.TrimEnd() }
    if ($stderr.Result) { Write-Host $stderr.Result.TrimEnd() }
    if ($process.ExitCode -ne 0) { throw "Installer lifecycle failed with exit code $($process.ExitCode)" }
} finally {
    $process.Dispose()
}
