<#
.SYNOPSIS
    Safe, non-destructive MITRE ATT&CK telemetry generator to validate end-to-end
    Sysmon -> Wazuh Agent -> Wazuh Manager -> Alerts pipeline.
.NOTES
    Executes ONLY benign commands (echo, whoami, ipconfig, certutil -?, temp file write/delete).
#>

[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"

Write-Host "=== Sysmon-to-SIEM Safe Threat Simulation (Non-Destructive) ===" -ForegroundColor Cyan

# 1. T1033 / T1087 - Host & Account Reconnaissance (Rule 100102)
try {
    Write-Host "[1/5] Simulating Reconnaissance (T1033 / T1087)..." -ForegroundColor Yellow
    $null = & whoami.exe
    $null = & ipconfig.exe
    $null = & net.exe user
    Write-Host "      [OK] Triggered whoami, ipconfig, net user." -ForegroundColor Green
} catch {
    Write-Warning "Recon simulation error: $($_.Exception.Message)"
}

# 2. T1059.001 - Encoded PowerShell Command (Rule 100100)
try {
    Write-Host "[2/5] Simulating Encoded PowerShell (T1059.001)..." -ForegroundColor Yellow
    $harmlessCmd = 'Write-Output "Sysmon-SOC-Lab-Benign-Encoded-Test"'
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($harmlessCmd))
    $output = & powershell.exe -NoProfile -NonInteractive -EncodedCommand $encoded
    Write-Host "      [OK] Encoded command output: $output" -ForegroundColor Green
} catch {
    Write-Warning "Encoded PowerShell simulation error: $($_.Exception.Message)"
}

# 3. T1218 - LOLBin Execution (Rule 100101)
try {
    Write-Host "[3/5] Simulating LOLBin execution via certutil help check (T1218)..." -ForegroundColor Yellow
    $null = & certutil.exe -?
    Write-Host "      [OK] Triggered benign certutil.exe -? invocation." -ForegroundColor Green
} catch {
    Write-Warning "LOLBin simulation error: $($_.Exception.Message)"
}

# 4. T1059 - Script Drop in %TEMP% (Rule 100105)
try {
    Write-Host "[4/5] Simulating Suspicious Script Drop in TEMP (T1059)..." -ForegroundColor Yellow
    $tempScript = Join-Path $env:TEMP "sysmon_soc_lab_benign_test.ps1"
    Set-Content -Path $tempScript -Value '# Benign Sysmon Event ID 11 test file' -Encoding UTF8
    Start-Sleep -Milliseconds 500
    Remove-Item -Path $tempScript -Force -ErrorAction SilentlyContinue
    Write-Host "      [OK] Created and removed $tempScript." -ForegroundColor Green
} catch {
    Write-Warning "Temp script drop simulation error: $($_.Exception.Message)"
}

# 5. T1571 - Outbound Connection Probe on Non-Standard Port 4444 (Rule 100103)
try {
    Write-Host "[5/5] Simulating Non-Standard Port 4444 Connection Probe (T1571)..." -ForegroundColor Yellow
    $tcp = New-Object System.Net.Sockets.TcpClient
    $iar = $tcp.BeginConnect("127.0.0.1", 4444, $null, $null)
    $null = $iar.AsyncWaitHandle.WaitOne(500, $false)
    $tcp.Close()
    Write-Host "      [OK] Sent benign localhost TCP probe to port 4444." -ForegroundColor Green
} catch {
    Write-Host "      [OK] Port 4444 probe completed (connection refused as expected)." -ForegroundColor Green
}

Write-Host "`nSimulation complete! Wait 15-30 seconds, then check Wazuh Dashboard -> Threat Hunting (filter: rule.id: 10010*)." -ForegroundColor Cyan
