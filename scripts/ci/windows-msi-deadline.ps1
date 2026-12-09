# SPDX-License-Identifier: BUSL-1.1

[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$EvidenceDirectory,
    [Parameter(Mandatory)][string]$ReceiptName,
    [Diagnostics.Process]$Client,
    [string]$ProbeScript = (Join-Path $PSScriptRoot 'windows-msi-diagnostics.ps1'),
    [ValidateRange(1, 30)][int]$ProbeTimeoutSeconds = 5
)
$ErrorActionPreference = 'Stop'
$receipt = Join-Path $EvidenceDirectory "$ReceiptName.stuck.txt"
$clientId = if ($Client) { $Client.Id } else { 'none' }
$marker = "$([DateTime]::UtcNow.ToString('o')) deadline stage=$ReceiptName client_pid=$clientId"
Set-Content -LiteralPath $receipt -Value $marker
Add-Content -LiteralPath (Join-Path $EvidenceDirectory 'progress.log') -Value $marker
Write-Host "::notice::$marker"

# Release only the installer client started by this invocation. SCM and WMI
# may be the stalled components. Neither is consulted before recording failure.
if ($Client) {
    try {
        if (-not $Client.HasExited) { $Client.Kill() }
    } catch [InvalidOperationException] {
        if (-not $Client.HasExited) { throw }
    }
}

$start = [Diagnostics.ProcessStartInfo]::new()
$start.FileName = (Get-Process -Id $PID).Path
$start.UseShellExecute = $false
foreach ($arg in @('-NoProfile', '-NonInteractive', '-File', $ProbeScript,
        '-EvidenceDirectory', $EvidenceDirectory, '-ReceiptName', $ReceiptName)) {
    $start.ArgumentList.Add($arg)
}
$probe = [Diagnostics.Process]::Start($start)
try {
    if (-not $probe.WaitForExit(1000 * $ProbeTimeoutSeconds)) {
        Add-Content -LiteralPath $receipt -Value "diagnostic deadline after $ProbeTimeoutSeconds seconds"
        try {
            if (-not $probe.HasExited) { $probe.Kill($true) }
        } catch [InvalidOperationException] {
            if (-not $probe.HasExited) { throw }
        }
    } elseif ($probe.ExitCode -ne 0) {
        Add-Content -LiteralPath $receipt -Value "diagnostic process exit code $($probe.ExitCode)"
    }
} finally {
    $probe.Dispose()
}
