# SPDX-License-Identifier: BUSL-1.1

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$watchdog = Join-Path $PSScriptRoot 'windows-msi-watchdog.ps1'
$directory = [IO.Directory]::CreateTempSubdirectory('trstctl MSI watchdog ').FullName
try {
    $fixture = Join-Path $directory 'installer fixture.ps1'
    @'
param([string]$EvidenceDirectory, [string]$Mode)
$ErrorActionPreference = 'Stop'
Set-Content -LiteralPath (Join-Path $EvidenceDirectory 'progress.log') -Value $Mode
switch ($Mode) {
    'complete' { Write-Output 'installer completed' }
    'failed' { exit 23 }
    'pending' {
        $start = [Diagnostics.ProcessStartInfo]::new()
        $start.FileName = (Get-Process -Id $PID).Path
        foreach ($arg in @('-NoProfile', '-NonInteractive', '-Command', 'Start-Sleep -Seconds 60')) {
            $start.ArgumentList.Add($arg)
        }
        $child = [Diagnostics.Process]::Start($start)
        Set-Content -LiteralPath (Join-Path $EvidenceDirectory 'owned-pids.txt') -Value @($PID, $child.Id)
        Start-Sleep -Seconds 60
    }
}
'@ | Set-Content -LiteralPath $fixture

    foreach ($mode in @('complete', 'failed', 'pending')) {
        $observed = ''
        try {
            & $watchdog -ScriptPath $fixture -ScriptArguments @('-EvidenceDirectory', $directory, '-Mode', $mode) -EvidenceDirectory $directory -TimeoutSeconds 15
        } catch {
            $observed = $_.Exception.Message
        }
        switch ($mode) {
            'complete' {
                if ($observed) { throw "successful installer was refused: $observed" }
            }
            'failed' {
                if ($observed -notmatch 'exit code 23') { throw "installer failure was lost: $observed" }
            }
            'pending' {
                if ($observed -notmatch 'deadline') { throw "installer timeout was lost: $observed" }
                $receipt = Get-Content -LiteralPath (Join-Path $directory 'watchdog.txt') -Raw
                if ($receipt -notmatch 'pending') { throw 'the timeout receipt lost the last installer stage' }
                foreach ($ownedId in (Get-Content -LiteralPath (Join-Path $directory 'owned-pids.txt'))) {
                    $p = Get-Process -Id $ownedId -ErrorAction SilentlyContinue
                    if ($null -ne $p -and -not $p.WaitForExit(3000)) { throw "fixture process $ownedId is still running" }
                }
            }
        }
    }
} finally {
    Remove-Item -LiteralPath $directory -Recurse -Force
}
