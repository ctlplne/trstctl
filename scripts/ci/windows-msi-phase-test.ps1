# SPDX-License-Identifier: BUSL-1.1

$ErrorActionPreference = 'Stop'
$dir = [IO.Directory]::CreateTempSubdirectory('trstctl MSI phase test ').FullName
$phaseScript = Join-Path $dir 'windows-msi-phase.ps1'
$verifier = Join-Path $PSScriptRoot 'windows-msi-lifecycle.ps1'
$phases = @('prepare-state', '01-install-prior', '02-scm-stop-start', '03-repair-prior', '03-verify-repair',
    '04-upgrade-current', '04-verify-current', '05-downgrade-refused', '06-resume-simulation', '07-uninstall-current','07-verify-removal')
Push-Location $dir
try {
    Copy-Item (Join-Path $PSScriptRoot 'windows-msi-phase.ps1') $phaseScript
    Copy-Item (Join-Path $PSScriptRoot 'windows-msi-start-worker.py') $dir
    New-Item -ItemType Directory -Path 'dist/prior' -Force | Out-Null
    $inputs = @{PriorMsi='dist/prior/trstctl-agent-prior.msi'; CurrentMsi='dist/trstctl-agent.msi'; CurrentExe='dist/trstctl-agent.exe'}
    foreach ($path in $inputs.Values) { Set-Content -LiteralPath $path -Value 'fixture' }
    @'
param($PriorMsi, $CurrentMsi, $CurrentExe, $EvidenceDirectory, $Mode)
$ErrorActionPreference = 'Stop'
$outcome = 'failed'
try {
    [Console]::Error.WriteLine('installer fixture started')
    foreach ($p in @('prepare-state','01-install-prior','02-scm-stop-start','03-repair-prior','03-verify-repair','04-upgrade-current','04-verify-current','05-downgrade-refused','06-resume-simulation','07-uninstall-current','07-verify-removal')) {
        [IO.File]::WriteAllText((Join-Path $EvidenceDirectory "ready-$p"), '')
        $clock = [Diagnostics.Stopwatch]::StartNew()
        while (-not [IO.File]::Exists((Join-Path $EvidenceDirectory "allow-$p"))) {
            if ($clock.Elapsed.TotalSeconds -gt 15) { throw 'test phase never granted' }
            Start-Sleep -Milliseconds 25
        }
        if ($p -eq '03-repair-prior' -and [IO.File]::Exists((Join-Path $EvidenceDirectory 'fail-at-repair'))) { return }
        Add-Content -LiteralPath (Join-Path $EvidenceDirectory 'executed') -Value $p
    }
    @{result='passed'} | ConvertTo-Json | Set-Content (Join-Path $EvidenceDirectory 'windows-msi-lifecycle-summary.json')
    foreach ($stage in @('04-upgraded-current','05-current-preserved-after-downgrade','06-resume-simulation')) {
        @{binarySha256=(Get-FileHash $CurrentExe).Hash} | ConvertTo-Json | Set-Content (Join-Path $EvidenceDirectory "$stage.json")
    }
    $outcome = 'passed'
} finally {
    [IO.File]::WriteAllText((Join-Path $EvidenceDirectory 'worker-result.txt'), $outcome)
}
'@ | Set-Content -LiteralPath (Join-Path $dir 'windows-msi-lifecycle.ps1')

    $success = Join-Path $dir 'success'
    # Actions drains both output streams before advancing to its next step.
    # Run preparation in a separate shell and check for EOF while the worker
    # is still waiting for the second step's permission.
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = (Get-Process -Id $PID).Path
    $start.WorkingDirectory = $dir
    $start.UseShellExecute = $false
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    foreach ($arg in @('-NoProfile', '-NonInteractive', '-File', $phaseScript,
            '-Phase', 'prepare-state', '-EvidenceDirectory', $success)) {
        $start.ArgumentList.Add($arg)
    }
    $foreground = [Diagnostics.Process]::Start($start)
    try {
        $stdout = $foreground.StandardOutput.ReadToEndAsync()
        $stderr = $foreground.StandardError.ReadToEndAsync()
        if (-not $foreground.WaitForExit(12000) -or $foreground.ExitCode -ne 0) {
            throw 'the foreground preparation step did not finish successfully'
        }
        $drained = [Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($stdout, $stderr), 3000)
        foreach ($phase in ($phases | Select-Object -Skip 1)) { & $phaseScript -Phase $phase -EvidenceDirectory $success }
        if (-not $drained) { throw 'the installer worker retained the foreground output pipe between steps' }
        $workerConsole = Get-Content -LiteralPath (Join-Path $success 'worker-console.log') -Raw
        if ($workerConsole -notmatch 'installer fixture started' -or $stderr.Result -match 'installer fixture started') {
            throw 'the worker startup diagnostic did not reach its own evidence file'
        }
    } finally { $foreground.Dispose() }
    & $verifier @inputs -EvidenceDirectory $success -Mode verify
    if ((Get-Content (Join-Path $success 'executed')) -join ',' -ne ($phases -join ',')) {
        throw 'the coordinated run omitted or reordered installer work'
    }
    foreach ($stage in @('04-upgraded-current','05-current-preserved-after-downgrade','06-resume-simulation')) {
        $receipt = Join-Path $success "$stage.json"
        $original = Get-Content -LiteralPath $receipt -Raw
        @{binarySha256='different'} | ConvertTo-Json | Set-Content -LiteralPath $receipt
        $refused = $false
        try { & $verifier @inputs -EvidenceDirectory $success -Mode verify }
        catch { $refused = $_.Exception.Message -like "*$stage*current executable*" }
        if (-not $refused) { throw "terminal proof accepted the wrong executable after $stage" }
        Set-Content -LiteralPath $receipt -Value $original
    }

    $failure = Join-Path $dir 'failure'
    & $phaseScript -Phase 'prepare-state' -EvidenceDirectory $failure
    $refused = $false
    try { & $phaseScript -Phase '04-upgrade-current' -EvidenceDirectory $failure }
    catch { $refused = $_.Exception.Message -match 'preceding installer phase' }
    if (-not $refused -or (Test-Path (Join-Path $failure 'allow-04-upgrade-current'))) {
        throw 'an out-of-order step was allowed to start native work'
    }
    Set-Content (Join-Path $failure 'fail-at-repair') 'fixture'
    & $phaseScript -Phase '01-install-prior' -EvidenceDirectory $failure
    & $phaseScript -Phase '02-scm-stop-start' -EvidenceDirectory $failure
    $refused = $false
    try { & $phaseScript -Phase '03-repair-prior' -EvidenceDirectory $failure }
    catch { $refused = $_.Exception.Message -match 'worker ended before 03-repair-prior' }
    if (-not $refused) { throw 'the foreground repair step lost its worker failure' }
} finally {
    Pop-Location
    Remove-Item -LiteralPath $dir -Recurse -Force
}
