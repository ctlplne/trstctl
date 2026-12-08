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
    [string]$EvidenceDirectory
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$serviceName = 'trstctl-agent'
$stateDirectory = Join-Path $env:ProgramData 'trstctl'
$tokenPath = Join-Path $stateDirectory 'bootstrap-token.txt'
$caPath = Join-Path $stateDirectory 'ca-bundle.pem'
$installedExe = Join-Path $env:ProgramFiles 'trstctl\trstctl-agent.exe'
$sinkJob = $null
$testCertificate = $null

New-Item -ItemType Directory -Force -Path $EvidenceDirectory | Out-Null
New-Item -ItemType Directory -Force -Path $stateDirectory | Out-Null
# The state directory belongs to Administrators and is closed to everyone but
# Local System and Administrators before any secret is written into it.
icacls $stateDirectory /setowner '*S-1-5-32-544' | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls /setowner failed for $stateDirectory" }
icacls $stateDirectory /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls /grant failed for $stateDirectory" }
Set-Content -LiteralPath $tokenPath -Value 'qa-bootstrap-token-file-only' -NoNewline

$MsiTimeoutSeconds = 300

# Every stage is announced and appended to progress.log, so a run that stops
# shows where.
function Write-Stage {
    param([Parameter(Mandatory = $true)][string]$Name)
    $line = '{0} {1}' -f (Get-Date).ToUniversalTime().ToString('o'), $Name
    Write-Host "::notice::lifecycle stage: $Name"
    Add-Content -LiteralPath (Join-Path $EvidenceDirectory 'progress.log') -Value $line
}

# A watchdog in its own process. The steps below each have a deadline, yet the
# lifecycle has still stopped with no output until the job's own limit, which
# also discards the log and the evidence upload. If this script is still alive
# after the limit, the watchdog records what is running and ends it, so the step
# fails with its log and evidence instead.
$WatchdogSeconds = 900
$watchdogScript = @"
Start-Sleep -Seconds $WatchdogSeconds
`$out = Join-Path '$EvidenceDirectory' 'watchdog.txt'
'watchdog fired after $WatchdogSeconds seconds' | Set-Content -LiteralPath `$out
(sc.exe queryex $serviceName 2>&1 | Out-String) | Add-Content -LiteralPath `$out
(Get-CimInstance -ClassName Win32_Process -Filter "Name='msiexec.exe' OR Name='trstctl-agent.exe' OR Name='pwsh.exe' OR Name='sc.exe' OR Name='icacls.exe'" |
    Select-Object ProcessId, ParentProcessId, Name, CreationDate, CommandLine | Format-List | Out-String) | Add-Content -LiteralPath `$out
Get-Content -LiteralPath `$out | Write-Host
Stop-Process -Id $PID -Force
"@
# Run from a file: a multi-line -Command argument does not survive Start-Process quoting.
$watchdogPath = Join-Path $EvidenceDirectory 'watchdog.ps1'
Set-Content -LiteralPath $watchdogPath -Value $watchdogScript
$watchdog = Start-Process -FilePath 'pwsh' -ArgumentList '-NoProfile', '-NonInteractive', '-File', "`"$watchdogPath`"" -PassThru -WindowStyle Hidden
Write-Stage 'start'

# What was running when a step stopped making progress.
function Write-StuckEvidence {
    param([Parameter(Mandatory = $true)][string]$ReceiptName)

    $lines = @(
        (sc.exe queryex $serviceName 2>&1 | Out-String),
        (Get-CimInstance -ClassName Win32_Process -Filter "Name='msiexec.exe' OR Name='trstctl-agent.exe'" |
            Select-Object ProcessId, ParentProcessId, Name, CreationDate, CommandLine | Format-List | Out-String)
    )
    $lines | Write-Host
    $lines | Set-Content -LiteralPath (Join-Path $EvidenceDirectory "$ReceiptName.stuck.txt")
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
    $process = Start-Process -FilePath 'msiexec.exe' -ArgumentList "$Arguments /l*v `"$logPath`"" -PassThru
    $null = $process.Handle
    if (-not $process.WaitForExit($MsiTimeoutSeconds * 1000)) {
        Write-StuckEvidence -ReceiptName $ReceiptName
        if (Test-Path -LiteralPath $logPath) { Get-Content -LiteralPath $logPath -Tail 60 | Write-Host }
        Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue
        throw "$ReceiptName did not finish within $MsiTimeoutSeconds seconds; inspect $logPath"
    }
    $process.WaitForExit()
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
    # A repair takes no properties from its command line; the remembered
    # settings must keep the enrollment URL and server in the arguments.
    if ($service.PathName -notmatch [regex]::Escape('--enroll-url https://127.0.0.1:18443') -or
        $service.PathName -notmatch [regex]::Escape('--server 127.0.0.1:19443')) {
        throw "${Stage}: service command line lost its first-boot settings: $($service.PathName)"
    }
    Wait-AgentRunning

    $failureActions = (sc.exe qfailure $serviceName 2>&1 | Out-String)
    $failureFlag = (sc.exe qfailureflag $serviceName 2>&1 | Out-String)
    if (($failureActions | Select-String -Pattern 'RESTART' -AllMatches).Matches.Count -lt 3) {
        throw "${Stage}: SCM does not report three restart recovery actions: $failureActions"
    }
    if ($failureFlag -notmatch 'TRUE|1') {
        throw "${Stage}: SCM is not configured to recover from non-crash error exits: $failureFlag"
    }

    [ordered]@{
        stage = $Stage
        state = (Get-Service -Name $serviceName).Status.ToString()
        startMode = $service.StartMode
        tokenFileArgument = $true
        tokenValueInCommandLine = $false
        restartActions = 3
        binarySha256 = (Get-FileHash -LiteralPath $installedExe -Algorithm SHA256).Hash.ToLowerInvariant()
    } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $EvidenceDirectory "$Stage.json")
}

try {
    # The service needs to remain alive long enough for the installer and SCM
    # lifecycle assertions. This loopback TCP sink accepts the enrollment TLS
    # connection but deliberately never completes the handshake. No external
    # service, credential, or network access is involved.
    Write-Stage 'sink'
    $sinkJob = Start-Job -ScriptBlock {
        $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 18443)
        $listener.Start()
        # Poll instead of blocking in AcceptTcpClient: Stop-Job cannot interrupt
        # a blocking .NET call, so a sink that happened to be waiting for a
        # connection at cleanup time hung this step until the job timed out.
        # Start-Sleep is interruptible. Accepted connections are held open (the
        # handshake never completes) and several can be held at once.
        $clients = [System.Collections.Generic.List[System.Net.Sockets.TcpClient]]::new()
        try {
            while ($true) {
                while ($listener.Pending()) { $clients.Add($listener.AcceptTcpClient()) }
                Start-Sleep -Milliseconds 100
            }
        } finally {
            foreach ($client in $clients) { $client.Dispose() }
            $listener.Stop()
        }
    }
    Start-Sleep -Seconds 1

    $testCertificate = New-SelfSignedCertificate -DnsName 'localhost' -CertStoreLocation 'Cert:\CurrentUser\My'
    $base64 = [Convert]::ToBase64String($testCertificate.RawData, [System.Base64FormattingOptions]::InsertLineBreaks)
    Set-Content -LiteralPath $caPath -Value "-----BEGIN CERTIFICATE-----`r`n$base64`r`n-----END CERTIFICATE-----`r`n" -NoNewline

    $properties = "ENROLLURL=https://127.0.0.1:18443 SERVER=127.0.0.1:19443 SERVERNAME=localhost CABUNDLE=`"$caPath`" BOOTSTRAPTOKENFILE=`"$tokenPath`""
    Write-Stage '01-install-prior'
    Invoke-Msi -Arguments "/i `"$PriorMsi`" /qn /norestart $properties" -ReceiptName '01-install-prior' | Out-Null
    Assert-ServiceContract -Stage '01-installed-prior'

    Write-Stage '02-scm-stop-start'
    Restart-AgentService -ReceiptName '02-scm-stop-start'
    Assert-ServiceContract -Stage '02-scm-stop-start'

    Write-Stage '03-repair-prior'
    Invoke-Msi -Arguments "/fa `"$PriorMsi`" /qn /norestart $properties" -ReceiptName '03-repair-prior' | Out-Null
    Assert-ServiceContract -Stage '03-repaired-prior'

    $priorHash = (Get-FileHash -LiteralPath $installedExe -Algorithm SHA256).Hash
    Write-Stage '04-upgrade-current'
    Invoke-Msi -Arguments "/i `"$CurrentMsi`" /qn /norestart $properties" -ReceiptName '04-upgrade-current' | Out-Null
    Assert-ServiceContract -Stage '04-upgraded-current'
    $installedHash = (Get-FileHash -LiteralPath $installedExe -Algorithm SHA256).Hash
    $currentHash = (Get-FileHash -LiteralPath $CurrentExe -Algorithm SHA256).Hash
    if ($installedHash -ne $currentHash) {
        throw "upgrade did not install the current agent binary"
    }
    if ($installedHash -eq $priorHash) {
        throw "upgrade binary is indistinguishable from the prior fixture"
    }

    Write-Stage '05-downgrade-refused'
    $downgradeExit = Invoke-Msi -Arguments "/i `"$PriorMsi`" /qn /norestart $properties" -ReceiptName '05-downgrade-refused' -ExpectFailure
    Assert-ServiceContract -Stage '05-current-preserved-after-downgrade'

    Write-Stage '06-resume-simulation'
    Restart-AgentService -ReceiptName '06-resume-simulation'
    Assert-ServiceContract -Stage '06-resume-simulation'

    Write-Stage '07-uninstall-current'
    Invoke-Msi -Arguments "/x `"$CurrentMsi`" /qn /norestart" -ReceiptName '07-uninstall-current' | Out-Null
    if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) {
        throw "uninstall left Windows service $serviceName registered"
    }
    if (Test-Path -LiteralPath $installedExe) {
        throw "uninstall left $installedExe behind"
    }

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
    if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) {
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
    if ($null -ne $sinkJob) {
        # Bounded: never wait on the sink for longer than this.
        $stopping = Stop-Job -Job $sinkJob -PassThru -ErrorAction SilentlyContinue
        if ($null -ne $stopping) { $null = Wait-Job -Job $sinkJob -Timeout 20 }
        Remove-Job -Job $sinkJob -Force -ErrorAction SilentlyContinue
    }
    if ($null -ne $testCertificate) {
        Remove-Item -LiteralPath "Cert:\CurrentUser\My\$($testCertificate.Thumbprint)" -Force -ErrorAction SilentlyContinue
    }
    Remove-Item -LiteralPath $tokenPath -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $caPath -Force -ErrorAction SilentlyContinue
    Write-Stage 'done'
    if ($null -ne $watchdog -and -not $watchdog.HasExited) {
        Stop-Process -Id $watchdog.Id -Force -ErrorAction SilentlyContinue
    }
}
