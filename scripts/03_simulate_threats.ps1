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
    Write-Host "[1/6] Simulating Reconnaissance (T1033 / T1087)..." -ForegroundColor Yellow
    $null = & whoami.exe
    $null = & ipconfig.exe
    $null = & net.exe user
    Write-Host "      [OK] Triggered whoami, ipconfig, net user." -ForegroundColor Green
} catch {
    Write-Warning "Recon simulation error: $($_.Exception.Message)"
}

# 2. T1059.001 - Encoded PowerShell Command (Rule 100100)
try {
    Write-Host "[2/6] Simulating Encoded PowerShell (T1059.001)..." -ForegroundColor Yellow
    $harmlessCmd = 'Write-Output "Sysmon-SOC-Lab-Benign-Encoded-Test"'
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($harmlessCmd))
    $output = & powershell.exe -NoProfile -NonInteractive -EncodedCommand $encoded
    Write-Host "      [OK] Encoded command output: $output" -ForegroundColor Green
} catch {
    Write-Warning "Encoded PowerShell simulation error: $($_.Exception.Message)"
}

# 3. T1218 - LOLBin Execution (Rule 100101)
try {
    Write-Host "[3/6] Simulating LOLBin execution via certutil help check (T1218)..." -ForegroundColor Yellow
    $null = & certutil.exe -?
    Write-Host "      [OK] Triggered benign certutil.exe -? invocation." -ForegroundColor Green
} catch {
    Write-Warning "LOLBin simulation error: $($_.Exception.Message)"
}

# 4. T1059 - Script Drop in %TEMP% (Rule 100105)
try {
    Write-Host "[4/6] Simulating Suspicious Script Drop in TEMP (T1059)..." -ForegroundColor Yellow
    $tempScript = Join-Path $env:TEMP "sysmon_soc_lab_benign_test.ps1"
    Set-Content -Path $tempScript -Value '# Benign Sysmon Event ID 11 test file' -Encoding UTF8
    Start-Sleep -Milliseconds 500
    Remove-Item -Path $tempScript -Force -ErrorAction SilentlyContinue
    Write-Host "      [OK] Created and removed $tempScript." -ForegroundColor Green
} catch {
    Write-Warning "Temp script drop simulation error: $($_.Exception.Message)"
}

# 5. T1571 - Outbound Connection Probe on Non-Standard Port 4444 (Rule 100103)
# Sysmon Event ID 3 only logs established connections, so open a short-lived local listener.
$listener = $null
try {
    Write-Host "[5/6] Simulating Non-Standard Port 4444 Connection Probe (T1571)..." -ForegroundColor Yellow
    $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 4444)
    $listener.Start()
    $tcp = [System.Net.Sockets.TcpClient]::new()
    $tcp.Connect("127.0.0.1", 4444)
    $accepted = $listener.AcceptTcpClient()
    $accepted.Close()
    $tcp.Close()
    Write-Host "      [OK] Completed benign localhost TCP handshake on port 4444." -ForegroundColor Green
} catch {
    Write-Warning "Port 4444 probe error: $($_.Exception.Message)"
} finally {
    if ($null -ne $listener) {
        $listener.Stop()
    }
}

# 6. T1071.004 - DNS Query to High-Risk TLD (Rule 100107)
try {
    Write-Host "[6/6] Simulating High-Risk TLD DNS Query (T1071.004)..." -ForegroundColor Yellow
    $null = Resolve-DnsName -Name "soc-lab-canary.top" -DnsOnly -ErrorAction SilentlyContinue
    Write-Host "      [OK] Dispatched benign DNS query for soc-lab-canary.top." -ForegroundColor Green
} catch {
    Write-Host "      [OK] DNS query probe completed." -ForegroundColor Green
}

Write-Host "`nSimulation complete! Wait 15-30 seconds, then check Wazuh Dashboard -> Threat Hunting (filter: rule.id: 10010*)." -ForegroundColor Cyan
