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
if ($Mode -ne 'checkpoint-error') {
    Set-Content -LiteralPath (Join-Path $EvidenceDirectory 'progress.log') -Value $Mode
}
switch ($Mode) {
    'complete' { Write-Output 'installer completed' }
    'failed' { exit 23 }
    'live-stage' {
        Set-Content -LiteralPath (Join-Path $EvidenceDirectory 'progress.log') -Value '2026-01-01T00:00:00Z 04-upgrade-current'
        @('Action start 0:00:00: INSTALL.', 'Action start 0:00:01: StartServices.',
          'Property(S): PrivateFixtureProperty = private-fixture-value') |
            Set-Content -LiteralPath (Join-Path $EvidenceDirectory '04-upgrade-current.log') -Encoding Unicode
        # An observer must see the installer's current stage before it exits.
        # Output flushed only after a stalled child is killed cannot satisfy this.
        $deadline = [Diagnostics.Stopwatch]::StartNew()
        while ($deadline.Elapsed.TotalSeconds -lt 10) {
            if (Test-Path -LiteralPath (Join-Path $EvidenceDirectory 'stage-observed')) { return }
            Start-Sleep -Milliseconds 100
        }
        throw 'installer progress never reached the observer'
    }
    { $_ -in @('pending', 'checkpoint-error') } {
        $start = [Diagnostics.ProcessStartInfo]::new()
        $start.FileName = (Get-Process -Id $PID).Path
        foreach ($arg in @('-NoProfile', '-NonInteractive', '-Command', 'Start-Sleep -Seconds 60')) {
            $start.ArgumentList.Add($arg)
        }
        $child = [Diagnostics.Process]::Start($start)
        Set-Content -LiteralPath (Join-Path $EvidenceDirectory 'owned-pids.txt') -Value @($PID, $child.Id)
        if ($Mode -eq 'checkpoint-error') {
            New-Item -ItemType Directory -Path (Join-Path $EvidenceDirectory 'checkpoint.txt') | Out-Null
            Set-Content -LiteralPath (Join-Path $EvidenceDirectory 'progress.log') -Value $Mode
        }
        Start-Sleep -Seconds 60
    }
}
'@ | Set-Content -LiteralPath $fixture

    foreach ($mode in @('complete', 'failed', 'live-stage', 'pending')) {
        $observed = ''
        $previous = $null
        if ($mode -eq 'live-stage') {
            # Keep the previous complete checkpoint open while the watchdog
            # publishes its successor, as a foreground observer can on NTFS.
            $checkpoint = Join-Path $directory 'checkpoint.txt'
            [IO.File]::WriteAllText($checkpoint, 'previous complete stage')
            $previous = [IO.File]::Open($checkpoint, 'Open', 'Read', [IO.FileShare]'Read, Delete')
        }
        try {
            & $watchdog -ScriptPath $fixture -ScriptArguments @('-EvidenceDirectory', $directory, '-Mode', $mode) -EvidenceDirectory $directory -TimeoutSeconds 15 6>&1 | ForEach-Object {
                if ("$_" -match '04-upgrade-current \(last MSI action: StartServices\)$') {
                    Set-Content -LiteralPath (Join-Path $directory 'stage-observed') -Value 'received'
                }
                if ("$_" -match 'private-fixture-value') { throw 'installer property logged with the stage' }
                Write-Host $_
            }
        } catch {
            $observed = $_.Exception.Message
        } finally {
            if ($null -ne $previous) {
                try {
                    $reader = [IO.StreamReader]::new($previous)
                    try {
                        if ($reader.ReadToEnd() -ne 'previous complete stage') {
                            throw 'publishing a checkpoint changed a snapshot already open in an observer'
                        }
                    } finally { $reader.Dispose() }
                } finally { $previous.Dispose() }
            }
        }
        switch ($mode) {
            'complete' {
                if ($observed) { throw "successful installer was refused: $observed" }
            }
            'failed' {
                if ($observed -notmatch 'exit code 23') { throw "installer failure was lost: $observed" }
            }
            'live-stage' {
                if ($observed) { throw "installer stage was unavailable while it was running: $observed" }
                if ([IO.File]::ReadAllText($checkpoint) -ne 'previous complete stage') {
                    throw 'a published checkpoint path was replaced while its observer held it open'
                }
                $latest = Get-ChildItem -LiteralPath $directory -File -Filter 'checkpoint.txt.*' |
                    Sort-Object Name -Descending | Select-Object -First 1
                if (-not $latest -or [IO.File]::ReadAllText($latest.FullName) -notmatch '04-upgrade-current \(last MSI action: StartServices\)$') {
                    throw 'the current checkpoint was not independently readable after publication'
                }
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
    $failureDir = Join-Path $directory 'checkpoint failure'
    New-Item -ItemType Directory -Path $failureDir | Out-Null
    $failure = ''
    try {
        & $watchdog -ScriptPath $fixture -ScriptArguments @('-EvidenceDirectory', $failureDir, '-Mode', 'checkpoint-error') -EvidenceDirectory $failureDir -TimeoutSeconds 15
    } catch { $failure = $_.Exception.Message }
    if (-not $failure -or $failure -match 'deadline') { throw 'checkpoint publication error did not stop the watchdog' }
    foreach ($ownedId in (Get-Content -LiteralPath (Join-Path $failureDir 'owned-pids.txt'))) {
        $p = Get-Process -Id $ownedId -ErrorAction SilentlyContinue
        if ($null -ne $p -and -not $p.WaitForExit(3000)) { throw "checkpoint error left fixture process $ownedId running" }
    }
} finally {
    Remove-Item -LiteralPath $directory -Recurse -Force
}

& (Join-Path $PSScriptRoot 'windows-msi-phase-test.ps1')

& (Join-Path $PSScriptRoot 'windows-msi-deadline-test.ps1')

$python = if ($IsWindows) { 'python' } else { 'python3' }
& $python (Join-Path $PSScriptRoot 'windows_msi_removal_test.py')
if ($LASTEXITCODE -ne 0) { throw 'MSI removal verifier tests failed' }
