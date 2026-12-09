# SPDX-License-Identifier: BUSL-1.1

[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$EvidenceDirectory,
    [Parameter(Mandatory)][string]$ReceiptName
)
$ErrorActionPreference = 'Stop'
$outputPath = Join-Path $EvidenceDirectory "$ReceiptName.management.txt"
sc.exe queryex trstctl-agent 2>&1 | Out-File -LiteralPath $outputPath
Get-CimInstance -ClassName Win32_Process -Filter "Name='msiexec.exe' OR Name='trstctl-agent.exe'" |
    Select-Object ProcessId, ParentProcessId, Name, CreationDate |
    Format-List | Out-File -Append -LiteralPath $outputPath
