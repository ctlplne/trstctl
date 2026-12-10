# SPDX-License-Identifier: BUSL-1.1

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$PriorMsi,

    [Parameter(Mandatory = $true)]
    [string]$CurrentMsi,

    [Parameter(Mandatory = $true)]
    [string]$CurrentExe,

    [Parameter(Mandatory = $true)]
    [string]$EvidenceDirectory,

    [ValidateSet('foreground', 'worker', 'verify')]
    [string]$Mode = 'foreground',
    [switch]$LifecycleChild
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if ($Mode -eq 'verify') {
    $outcome = Get-Content -LiteralPath (Join-Path $EvidenceDirectory 'worker-result.txt') -Raw
    $summary = Get-Content -LiteralPath (Join-Path $EvidenceDirectory 'windows-msi-lifecycle-summary.json') -Raw | ConvertFrom-Json
    if ($outcome.Trim() -ne 'passed' -or $summary.result -ne 'passed') {
        throw 'The supervised installer did not finish all seven stages and cleanup'
    }
    $removal = Get-Content -LiteralPath (Join-Path $EvidenceDirectory '07-verified-removal.json') -Raw | ConvertFrom-Json
    if ($removal.serviceQueryExitCode -ne 1060 -or $removal.installedExecutableRemoved -isnot [bool] -or
        -not $removal.installedExecutableRemoved) {
        throw 'The native removal receipt must confirm both the missing service and executable'
    }
    $expectedHash = (Get-FileHash -LiteralPath $CurrentExe -Algorithm SHA256).Hash
    foreach ($stage in @('04-upgraded-current', '05-current-preserved-after-downgrade', '06-resume-simulation')) {
        $receipt = Get-Content -LiteralPath (Join-Path $EvidenceDirectory "$stage.json") -Raw | ConvertFrom-Json
        if ($receipt.binarySha256 -ne $expectedHash) {
            throw "The $stage receipt does not identify the current executable"
        }
    }
    Write-Host 'Windows installer lifecycle and cleanup passed'
    return
}

if (-not $LifecycleChild) {
    New-Item -ItemType Directory -Force -Path $EvidenceDirectory | Out-Null
    Set-Content -LiteralPath (Join-Path $EvidenceDirectory 'progress.log') -Value 'launch installer lifecycle'
    $arguments = @('-LifecycleChild', '-PriorMsi', $PriorMsi, '-CurrentMsi', $CurrentMsi,
        '-CurrentExe', $CurrentExe, '-EvidenceDirectory', $EvidenceDirectory)
    $watchdog = Join-Path $PSScriptRoot 'windows-msi-watchdog.ps1'
    if ($Mode -eq 'worker') {
        $outcome = 'failed'
        try {
            & $watchdog -ScriptPath $PSCommandPath -ScriptArguments ($arguments + @('-Mode', 'worker')) -EvidenceDirectory $EvidenceDirectory *> (Join-Path $EvidenceDirectory 'worker.log')
            $outcome = 'passed'
        } catch {
            Set-Content -LiteralPath (Join-Path $EvidenceDirectory 'worker-error.txt') -Value $_.Exception.Message
            throw
        } finally {
            $temp = Join-Path $EvidenceDirectory 'worker-result.tmp'
            [IO.File]::WriteAllText($temp, $outcome)
            [IO.File]::Move($temp, (Join-Path $EvidenceDirectory 'worker-result.txt'))
        }
    } else {
        & $watchdog -ScriptPath $PSCommandPath -ScriptArguments $arguments -EvidenceDirectory $EvidenceDirectory
    }
    return
}

$serviceName = 'trstctl-agent'
$stateDirectory = Join-Path $env:ProgramData 'trstctl'
$tokenPath = Join-Path $stateDirectory 'bootstrap token.txt'
$caPath = Join-Path $stateDirectory 'ca bundle.pem'
$installedExe = Join-Path $env:ProgramFiles 'trstctl\trstctl-agent.exe'
$sink = $null
$testCertificate = $null
$serviceRemovalVerified = $false

$MsiTimeoutSeconds = 300

# Every stage is announced and appended to progress.log, so a run that stops
# shows where.
function Write-Stage {
    param([Parameter(Mandatory = $true)][string]$Name)
    $line = '{0} {1}' -f (Get-Date).ToUniversalTime().ToString('o'), $Name
    Write-Host "::notice::lifecycle stage: $Name"
    Add-Content -LiteralPath (Join-Path $EvidenceDirectory 'progress.log') -Value $line
}

function Start-LifecyclePhase {
    param([string]$Name)
    if ($Mode -eq 'worker') {
        # GitHub publishes the foreground step name before granting this phase.
        # If the machine is lost mid-call, its job timeline still names the call.
        [IO.File]::WriteAllText((Join-Path $EvidenceDirectory "ready-$Name"), '')
        $grant = Join-Path $EvidenceDirectory "allow-$Name"
        while (-not [IO.File]::Exists($grant)) { Start-Sleep -Milliseconds 100 }
    }
    Write-Stage $Name
}

Start-LifecyclePhase 'prepare-state'
New-Item -ItemType Directory -Force -Path $stateDirectory | Out-Null
# The state directory belongs to Administrators and is closed to everyone but
# Local System and Administrators before any secret is written into it.
icacls $stateDirectory /setowner '*S-1-5-32-544' | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls /setowner failed for $stateDirectory" }
icacls $stateDirectory /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls /grant failed for $stateDirectory" }
Set-Content -LiteralPath $tokenPath -Value 'qa-bootstrap-token-file-only' -NoNewline

# What was running when a step stopped making progress.
function Write-StuckEvidence {
    param([Parameter(Mandatory = $true)][string]$ReceiptName, [Diagnostics.Process]$Client)
    & (Join-Path $PSScriptRoot 'windows-msi-deadline.ps1') -EvidenceDirectory $EvidenceDirectory -ReceiptName $ReceiptName -Client $Client
}

# Stop and start through the SCM, each with a deadline.
function Restart-AgentService {
    param([Parameter(Mandatory = $true)][string]$ReceiptName, [int]$Seconds = 90)

    sc.exe stop $serviceName | Out-Null
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ((Get-Service -Name $serviceName -ErrorAction Stop).Status -ne 'Stopped') {
        if ((Get-Date) -ge $deadline) {
            Write-StuckEvidence -ReceiptName $ReceiptName
            throw "Windows service $serviceName did not stop within $Seconds seconds"
        }
        Start-Sleep -Milliseconds 250
    }
    # sc.exe returns at once; Start-Service waits on a pending start with no
    # deadline of its own.
    sc.exe start $serviceName | Out-Null
    Wait-AgentRunning -Seconds 60
}

function Invoke-Msi {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Arguments,
        [Parameter(Mandatory = $true)]
        [string]$ReceiptName,
        [switch]$ExpectFailure
    )

    $logPath = Join-Path $EvidenceDirectory "$ReceiptName.log"
    # Bounded: an installer that waits on a service, a lock or a prompt fails
    # this step with its evidence instead of running out the job's clock.
    $process = Start-Process -FilePath 'msiexec.exe' -ArgumentList "$Arguments /l*v! `"$logPath`"" -PassThru
    $null = $process.Handle
    if (-not $process.WaitForExit($MsiTimeoutSeconds * 1000)) {
        Write-StuckEvidence -ReceiptName $ReceiptName -Client $process
        throw "$ReceiptName did not finish within $MsiTimeoutSeconds seconds; inspect $logPath"
    }
    if ($ExpectFailure) {
        if ($process.ExitCode -eq 0) {
            throw "$ReceiptName unexpectedly succeeded"
        }
    } elseif ($process.ExitCode -ne 0) {
        throw "$ReceiptName failed with msiexec exit code $($process.ExitCode); inspect $logPath"
    }
    return $process.ExitCode
}

function Get-AgentService {
    $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='$serviceName'" -ErrorAction SilentlyContinue
    if ($null -eq $service) {
        throw "Windows service $serviceName is not registered"
    }
    return $service
}

function Wait-AgentRunning {
    param([int]$Seconds = 15)

    $deadline = (Get-Date).AddSeconds($Seconds)
    do {
        $service = Get-Service -Name $serviceName -ErrorAction Stop
        if ($service.Status -eq 'Running') {
            return
        }
        Start-Sleep -Milliseconds 250
    } while ((Get-Date) -lt $deadline)
    throw "Windows service $serviceName did not reach Running within $Seconds seconds"
}

function Assert-ServiceContract {
    param([string]$Stage)

    Write-Stage "$Stage-read-service-registration"
    $service = Get-AgentService
    if ($service.StartMode -ne 'Auto') {
        throw "${Stage}: service StartMode is $($service.StartMode), want Auto"
    }
    if ($service.PathName -notmatch '--bootstrap-token-file') {
        throw "${Stage}: service command line does not use the bootstrap token file"
    }
    if ($service.PathName -match 'qa-bootstrap-token-file-only') {
        throw "${Stage}: bootstrap token value leaked into the service command line"
    }
    if ($service.PathName -notmatch [regex]::Escape("--bootstrap-token-file `"$tokenPath`"") -or
        $service.PathName -notmatch [regex]::Escape("--ca-bundle `"$caPath`"")) {
        throw "${Stage}: the registered service did not preserve both file paths as individual arguments"
    }
    # A repair takes no properties from its command line; the remembered
    # settings must keep the enrollment URL and server in the arguments.
    if ($service.PathName -notmatch [regex]::Escape('--enroll-url https://127.0.0.1:18443') -or
        $service.PathName -notmatch [regex]::Escape('--server 127.0.0.1:19443')) {
        throw "${Stage}: service command line lost its first-boot settings: $($service.PathName)"
    }
    Wait-AgentRunning

    Write-Stage "$Stage-read-recovery-policy"
    $failureActions = (sc.exe qfailure $serviceName 2>&1 | Out-String)
    $failureFlag = (sc.exe qfailureflag $serviceName 2>&1 | Out-String)
    if (($failureActions | Select-String -Pattern 'RESTART' -AllMatches).Matches.Count -lt 3) {
        throw "${Stage}: SCM does not report three restart recovery actions: $failureActions"
    }
    if ($failureFlag -notmatch 'TRUE|1') {
        throw "${Stage}: SCM is not configured to recover from non-crash error exits: $failureFlag"
    }

    $receipt = [ordered]@{
        stage = $Stage
        state = (Get-Service -Name $serviceName).Status.ToString()
        startMode = $service.StartMode
        tokenFileArgument = $true
        tokenValueInCommandLine = $false
        restartActions = 3
        binarySha256 = (Get-FileHash -LiteralPath $installedExe -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    if ($Stage -eq '02-scm-stop-start') {
        # Bind the next repair to the process that SCM actually restarted.
        $running = Get-AgentService
        if ($running.State -ne 'Running' -or $running.ProcessId -le 0) {
            throw 'The restarted service has no running process'
        }
        $agent = [Diagnostics.Process]::GetProcessById($running.ProcessId)
        try {
            if ($agent.Path -ne $installedExe -or $agent.HasExited) {
                throw 'The restarted service process does not match the installed agent'
            }
            $receipt.processId = $agent.Id
            $receipt.processStartUtcTicks = [string]$agent.StartTime.ToUniversalTime().Ticks
        } finally { $agent.Dispose() }
    }
    $receipt | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $EvidenceDirectory "$Stage.json")
}

try {
    # A listening socket completes TCP connections in the kernel. Leave them
    # queued so enrollment waits for TLS across the install, repair and restart
    # checks. Stopping this listener releases the pending connections directly.
    Write-Stage 'sink'
    $sink = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 18443)
    $sink.Start(32)

    Write-Stage 'create-fixture-certificate'
    $testCertificate = New-SelfSignedCertificate -DnsName 'localhost' -CertStoreLocation 'Cert:\CurrentUser\My'
    $base64 = [Convert]::ToBase64String($testCertificate.RawData, [System.Base64FormattingOptions]::InsertLineBreaks)
    Set-Content -LiteralPath $caPath -Value "-----BEGIN CERTIFICATE-----`r`n$base64`r`n-----END CERTIFICATE-----`r`n" -NoNewline

    $properties = "ENROLLURL=https://127.0.0.1:18443 SERVER=127.0.0.1:19443 SERVERNAME=localhost CABUNDLE=`"$caPath`" BOOTSTRAPTOKENFILE=`"$tokenPath`""
    Start-LifecyclePhase '01-install-prior'
    Invoke-Msi -Arguments "/i `"$PriorMsi`" /qn /norestart $properties" -ReceiptName '01-install-prior' | Out-Null
    Assert-ServiceContract -Stage '01-installed-prior'

    Start-LifecyclePhase '02-scm-stop-start'
    Restart-AgentService -ReceiptName '02-scm-stop-start'
    Assert-ServiceContract -Stage '02-scm-stop-start'

    Start-LifecyclePhase '03-repair-prior'
    Invoke-Msi -Arguments "/fa `"$PriorMsi`" /qn /norestart" -ReceiptName '03-repair-prior' | Out-Null
    Start-LifecyclePhase '03-verify-repair'
    Assert-ServiceContract -Stage '03-repaired-prior'

    $priorHash = (Get-FileHash -LiteralPath $installedExe -Algorithm SHA256).Hash
    Start-LifecyclePhase '04-upgrade-current'
    Invoke-Msi -Arguments "/i `"$CurrentMsi`" /qn /norestart $properties" -ReceiptName '04-upgrade-current' | Out-Null
    Start-LifecyclePhase '04-verify-current'
    Assert-ServiceContract -Stage '04-upgraded-current'
    $installedHash = (Get-FileHash -LiteralPath $installedExe -Algorithm SHA256).Hash
    $currentHash = (Get-FileHash -LiteralPath $CurrentExe -Algorithm SHA256).Hash
    if ($installedHash -ne $currentHash) {
        throw "upgrade did not install the current agent binary"
    }
    if ($installedHash -eq $priorHash) {
        throw "upgrade binary is indistinguishable from the prior fixture"
    }

    Start-LifecyclePhase '05-downgrade-refused'
    $downgradeExit = Invoke-Msi -Arguments "/i `"$PriorMsi`" /qn /norestart $properties" -ReceiptName '05-downgrade-refused' -ExpectFailure
    Assert-ServiceContract -Stage '05-current-preserved-after-downgrade'

    Start-LifecyclePhase '06-resume-simulation'
    Restart-AgentService -ReceiptName '06-resume-simulation'
    Assert-ServiceContract -Stage '06-resume-simulation'

    Start-LifecyclePhase '07-uninstall-current'
    Invoke-Msi -Arguments "/x `"$CurrentMsi`" /qn /norestart" -ReceiptName '07-uninstall-current' | Out-Null
    Start-LifecyclePhase '07-verify-removal'
    & python (Join-Path $PSScriptRoot 'windows_msi_removal.py') $serviceName $installedExe (Join-Path $EvidenceDirectory '07-verified-removal.json')
    if ($LASTEXITCODE -ne 0) { throw 'Native verification of service and executable removal failed' }
    $serviceRemovalVerified = $true
    Start-LifecyclePhase '07-cleanup'

    [ordered]@{
        result = 'passed'
        install = 'passed'
        scmStopStart = 'passed'
        repair = 'passed'
        majorUpgrade = 'passed'
        downgradeRefusal = 'passed'
        downgradeExitCode = $downgradeExit
        resumeSimulation = 'passed'
        uninstall = 'passed'
        note = 'A hosted runner can validate SCM stop/start and recovery configuration. A literal machine reboot remains a self-hosted qualification boundary.'
    } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $EvidenceDirectory 'windows-msi-lifecycle-summary.json')
} finally {
    Write-Stage 'cleanup'
    if (-not $serviceRemovalVerified -and (Get-Service -Name $serviceName -ErrorAction SilentlyContinue)) {
        # Bounded cleanup: Stop-Service waits on a pending stop for as long
        # as it lasts, which would run out the job's clock and lose the
        # evidence upload.
        sc.exe stop $serviceName | Out-Null
        $cleanupDeadline = (Get-Date).AddSeconds(60)
        while ((Get-Service -Name $serviceName -ErrorAction SilentlyContinue).Status -notin @('Stopped', $null)) {
            if ((Get-Date) -ge $cleanupDeadline) {
                Write-StuckEvidence -ReceiptName '99-cleanup'
                Get-Process -Name 'trstctl-agent' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
                break
            }
            Start-Sleep -Milliseconds 250
        }
        sc.exe delete $serviceName | Out-Null
    }
    if ($null -ne $sink) {
        Write-Stage 'cleanup-sink'
        $sink.Stop()
    }
    if ($null -ne $testCertificate) {
        Remove-Item -LiteralPath "Cert:\CurrentUser\My\$($testCertificate.Thumbprint)" -Force -ErrorAction SilentlyContinue
    }
    Remove-Item -LiteralPath $tokenPath -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $caPath -Force -ErrorAction SilentlyContinue
    Write-Stage 'done'
}
