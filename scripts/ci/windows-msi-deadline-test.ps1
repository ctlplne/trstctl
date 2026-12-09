# SPDX-License-Identifier: BUSL-1.1

# Exercise the same deadline handler the native MSI lifecycle uses. Neither
# Windows Installer nor the service manager is needed to simulate a stuck query.
$ErrorActionPreference = 'Stop'
$root = [IO.Directory]::CreateTempSubdirectory('trstctl-msi-deadline-').FullName
$client = $null
try {
    $probe = Join-Path $root 'slow probe.ps1'
    @'
param([string]$EvidenceDirectory, [string]$ReceiptName)
Set-Content -LiteralPath (Join-Path $EvidenceDirectory 'probe-pid') -Value $PID
Start-Sleep -Seconds 60
'@ | Set-Content -LiteralPath $probe
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = (Get-Process -Id $PID).Path
    $start.UseShellExecute = $false
    foreach ($arg in @('-NoProfile', '-NonInteractive', '-Command', 'Start-Sleep -Seconds 60')) {
        $start.ArgumentList.Add($arg)
    }
    $client = [Diagnostics.Process]::Start($start)
    $clock = [Diagnostics.Stopwatch]::StartNew()
    & (Join-Path $PSScriptRoot 'windows-msi-deadline.ps1') -EvidenceDirectory $root -ReceiptName '03-repair-prior' -Client $client -ProbeScript $probe -ProbeTimeoutSeconds 3
    $result = Get-Content -LiteralPath (Join-Path $root '03-repair-prior.stuck.txt') -Raw
    if ($clock.Elapsed.TotalSeconds -gt 10 -or $result -notmatch "client_pid=$($client.Id)" -or $result -notmatch 'diagnostic deadline') {
        throw 'Deadline must retain the owned client identity and return after a stuck management query'
    }
    if (-not $client.WaitForExit(2000)) { throw 'The owned installer client survived its deadline' }
    $probePid = [int](Get-Content -LiteralPath (Join-Path $root 'probe-pid') -Raw)
    $remaining = Get-Process -Id $probePid -ErrorAction SilentlyContinue
    if ($remaining -and -not $remaining.WaitForExit(2000)) { throw 'The stuck diagnostic child survived its deadline' }
} finally {
    if ($client) {
        if (-not $client.HasExited) { $client.Kill() }
        $client.Dispose()
    }
    Remove-Item -LiteralPath $root -Recurse -Force
}
