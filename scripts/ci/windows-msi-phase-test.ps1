# SPDX-License-Identifier: BUSL-1.1

$ErrorActionPreference = 'Stop'
$dir = [IO.Directory]::CreateTempSubdirectory('trstctl MSI phase test ').FullName
$phaseScript = Join-Path $dir 'windows-msi-phase.ps1'
$verifier = Join-Path $PSScriptRoot 'windows-msi-lifecycle.ps1'
$phases = @('prepare-state', '01-install-prior', '02-scm-stop-start', '03-repair-prior', '03-verify-repair',
    '04-upgrade-current', '04-verify-current', '05-downgrade-refused', '06-resume-simulation', '07-uninstall-current', '07-verify-removal', '07-cleanup')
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
    foreach ($p in @('prepare-state','01-install-prior','02-scm-stop-start','03-repair-prior','03-verify-repair','04-upgrade-current','04-verify-current','05-downgrade-refused','06-resume-simulation','07-uninstall-current','07-verify-removal','07-cleanup')) {
        [IO.File]::WriteAllText((Join-Path $EvidenceDirectory "ready-$p"), '')
        $clock = [Diagnostics.Stopwatch]::StartNew()
        while (-not [IO.File]::Exists((Join-Path $EvidenceDirectory "allow-$p"))) {
            if ($clock.Elapsed.TotalSeconds -gt 15) { throw 'test phase never granted' }
            Start-Sleep -Milliseconds 25
        }
        if ($p -eq '03-repair-prior' -and [IO.File]::Exists((Join-Path $EvidenceDirectory 'fail-at-repair'))) { return }
        if ($p -eq '03-repair-prior') {
            $log = Join-Path $EvidenceDirectory '03-repair-prior.log'
            $prefix = 'MSI (s) (D0:C8) [20:39:05:060]: Executing op: '
            foreach ($item in @(
                @('service-stop', 'ServiceControl(,Name=trstctl-agent,Action=2,Wait=1,)'),
                @('install-files', 'ActionStart(Name=InstallFiles,Description=Copying files,)'),
                @('file-copy', 'FileCopy(SourceName=short.exe|trstctl-agent.exe,SourceCabKey=AgentExe,DestName=trstctl-agent.exe,)'),
                @('service-start', 'ServiceControl(,Name=trstctl-agent,Action=1,Wait=1,)')
            )) {
                Add-Content -LiteralPath $log -Encoding Unicode -Value ($prefix + $item[1])
                $timer = [Diagnostics.Stopwatch]::StartNew()
                while (-not [IO.File]::Exists((Join-Path $EvidenceDirectory ('observed-' + $item[0])))) {
                    if ($timer.Elapsed.TotalSeconds -gt 12) { throw "the foreground did not observe $($item[0]) while the worker was running" }
                    Start-Sleep -Milliseconds 25
                }
            }
        }
        if ($p -eq '07-verify-removal') {
            @{serviceQueryExitCode=1060; installedExecutableRemoved=$true} | ConvertTo-Json | Set-Content (Join-Path $EvidenceDirectory '07-verified-removal.json')
        }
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
        foreach ($phase in ($phases | Select-Object -Skip 1)) {
            if ($phase -eq '03-repair-prior') {
                foreach ($op in @('service-stop', 'install-files', 'file-copy', 'service-start')) {
                    & $phaseScript -Phase $phase -EvidenceDirectory $success -RepairOperation $op
                    [IO.File]::WriteAllText((Join-Path $success "observed-$op"), '')
                }
            }
            & $phaseScript -Phase $phase -EvidenceDirectory $success
        }
        if (-not $drained) { throw 'the installer worker retained the foreground output pipe between steps' }
        $workerConsole = Get-Content -LiteralPath (Join-Path $success 'worker-console.log') -Raw
        if ($workerConsole -notmatch 'installer fixture started' -or $stderr.Result -match 'installer fixture started') {
            throw 'the worker startup diagnostic did not reach its own evidence file'
        }
    } finally { $foreground.Dispose() }
    & $verifier @inputs -EvidenceDirectory $success -Mode verify
    # A fresh phase reader sees the last complete publication, even with
    # an unfinished write beside it.
    [IO.File]::WriteAllText((Join-Path $success 'checkpoint.txt'), 'old stage')
    [IO.File]::WriteAllText((Join-Path $success 'checkpoint.txt.000001'), 'intermediate stage')
    [IO.File]::WriteAllText((Join-Path $success 'checkpoint.txt.000002'), 'latest complete stage')
    [IO.File]::WriteAllText((Join-Path $success 'checkpoint.tmp'), 'incomplete stage')
    $notice = (& $phaseScript -Phase '07-cleanup' -EvidenceDirectory $success 6>&1 | Out-String).Trim()
    if ($notice -ne '::notice::Installer checkpoint: latest complete stage') {
        throw "the phase did not observe exactly the latest complete checkpoint: $notice"
    }
    # A resumed step must respect the grant's original deadline, even when
    # the log, next phase or terminal success receipt is already visible.
    $accepted = @()
    foreach ($expired in @(
        @{Phase='03-repair-prior'; RepairOperation='service-stop'},
        @{Phase='03-repair-prior'},
        @{Phase='07-cleanup'}
    )) {
        $grant = Join-Path $success ("allow-" + $expired.Phase)
        $issued = [IO.File]::GetLastWriteTimeUtc($grant)
        try {
            [IO.File]::SetLastWriteTimeUtc($grant, [DateTime]::UtcNow.AddMinutes(-16))
            try {
                & $phaseScript @expired -EvidenceDirectory $success
                $accepted += "$($expired.Phase)/$($expired.RepairOperation)"
            } catch {
                if ($_.Exception.Message -notmatch 'within the lifecycle deadline') { throw }
            }
        } finally { [IO.File]::SetLastWriteTimeUtc($grant, $issued) }
    }
    if ($accepted.Count) { throw "Expired grants accepted for $($accepted -join ', ')" }
    # A stop request may still be waiting on the service process. Observe the
    # actual process lifetime using the identity retained before repair.
    $originalService = (Get-Process -Id $PID)
    $startedTicks = $originalService.StartTime.ToUniversalTime().Ticks
    $serviceReceipt = Join-Path $success '02-scm-stop-start.json'
    @{stage='02-scm-stop-start'; state='Running'; processId=$PID; processStartUtcTicks="$startedTicks"} |
        ConvertTo-Json | Set-Content -LiteralPath $serviceReceipt
    $refused = $false
    try { & $phaseScript -Phase '03-repair-prior' -EvidenceDirectory $success -RepairOperation 'service-exit' }
    catch { $refused = $_.Exception.Message -match 'without the native service-exit record' }
    if (-not $refused) { throw 'the stop record alone claimed the original process had exited' }
    # The operating system can reuse a PID for a later process.
    @{stage='02-scm-stop-start'; state='Running'; processId=$PID; processStartUtcTicks="$($startedTicks - 1)"} |
        ConvertTo-Json | Set-Content -LiteralPath $serviceReceipt
    & $phaseScript -Phase '03-repair-prior' -EvidenceDirectory $success -RepairOperation 'service-exit'
    # A real exited child must also be accepted once its PID has disappeared.
    $childStart = [Diagnostics.ProcessStartInfo]::new()
    $childStart.FileName = $originalService.Path
    foreach ($arg in @('-NoProfile', '-NonInteractive', '-Command', 'exit 0')) { $childStart.ArgumentList.Add($arg) }
    $child = [Diagnostics.Process]::Start($childStart)
    try {
        $ticks = $child.StartTime.ToUniversalTime().Ticks
        @{stage='02-scm-stop-start'; state='Running'; processId=$child.Id; processStartUtcTicks="$ticks"} |
            ConvertTo-Json | Set-Content -LiteralPath $serviceReceipt
        if (-not $child.WaitForExit(10000)) { throw 'the process lifetime fixture did not terminate' }
    } finally { $child.Dispose() }
    & $phaseScript -Phase '03-repair-prior' -EvidenceDirectory $success -RepairOperation 'service-exit'
    @{stage='02-scm-stop-start'; state='Running'} | ConvertTo-Json | Set-Content -LiteralPath $serviceReceipt
    $refused = $false
    try { & $phaseScript -Phase '03-repair-prior' -EvidenceDirectory $success -RepairOperation 'service-exit' }
    catch { $refused = $_.Exception.Message -match 'missing its process identity' }
    if (-not $refused) { throw 'missing pre-repair process identity was accepted as an exit' }
    # A scheduled action, another service and an installer property containing
    # similar text are all distinct from the agent's native stop operation.
    @('Action start 20:39:05: StopServices.',
      'MSI (s) (D0:C8) [20:39:05:060]: Executing op: ServiceControl(,Name=other,Action=2,Wait=1,)',
      'Property(S): Note = MSI (s) (D0:C8) [20:39:05:060]: Executing op: ServiceControl(,Name=trstctl-agent,Action=2,Wait=1,)') |
        Set-Content -LiteralPath (Join-Path $success '03-repair-prior.log') -Encoding Unicode
    $refused = $false
    try { & $phaseScript -Phase '03-repair-prior' -EvidenceDirectory $success -RepairOperation 'service-stop' }
    catch { $refused = $_.Exception.Message -match 'without the native service-stop record' }
    if (-not $refused) { throw 'a log without the native agent stop satisfied the repair observation' }
    @{stage='02-scm-stop-start'; state='Running'; processId=$PID; processStartUtcTicks="$($startedTicks - 1)"} |
        ConvertTo-Json | Set-Content -LiteralPath $serviceReceipt
    $refused = $false
    try { & $phaseScript -Phase '03-repair-prior' -EvidenceDirectory $success -RepairOperation 'service-exit' }
    catch { $refused = $_.Exception.Message -match 'without the native service-exit record' }
    if (-not $refused) { throw 'an exited process satisfied the observation without the native agent stop' }
    # Scheduling InstallFiles is distinct from executing it on the installer server.
    @('Action start 20:39:06: InstallFiles.',
      'MSI (c) (D0:C8) [20:39:06:060]: Executing op: ActionStart(Name=InstallFiles,)',
      'MSI (s) (D0:C8) [20:39:06:060]: Executing op: ActionStart(Name=InstallFilesExtra,)') |
        Set-Content -LiteralPath (Join-Path $success '03-repair-prior.log') -Encoding Unicode
    $refused = $false
    try { & $phaseScript -Phase '03-repair-prior' -EvidenceDirectory $success -RepairOperation 'install-files' }
    catch { $refused = $_.Exception.Message -match 'without the native install-files record' }
    if (-not $refused) { throw 'the foreground accepted an unrelated or scheduled file install action' }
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

    $receipt = Join-Path $success '07-verified-removal.json'
    foreach ($invalid in @(
        @{serviceQueryExitCode=5; installedExecutableRemoved=$true}
        @{serviceQueryExitCode=1060; installedExecutableRemoved=$false}
        @{serviceQueryExitCode=1060; installedExecutableRemoved='false'}
    )) {
        $invalid | ConvertTo-Json | Set-Content -LiteralPath $receipt
        $refused = $false
        try { & $verifier @inputs -EvidenceDirectory $success -Mode verify }
        catch { $refused = $_.Exception.Message -match 'native removal receipt' }
        if (-not $refused) { throw 'terminal proof accepted an invalid removal receipt' }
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
