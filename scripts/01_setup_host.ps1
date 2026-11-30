<#
.SYNOPSIS
    Verifies Sysmon installation, caps the Sysmon Event Log to 20 MB (20,971,520 bytes),
    and checks connectivity to Wazuh Manager ports 1514 and 1515.
.NOTES
    Run in PowerShell as Administrator.
#>

[CmdletBinding()]
param(
    [string]$SysmonExePath = "E:\programe\sysmon\Sysmon64.exe",
    [string]$SysmonConfigPath = "E:\programe\sysmon\sysmonconfig.xml",
    [string]$WazuhServerHost = "127.0.0.1",
    [int64]$MaxLogSizeBytes = 20971520  # 20 MB in bytes (wevtutil /ms expects bytes, NOT kilobytes)
)

$ErrorActionPreference = "Stop"

function Test-IsAdmin {
    $currentPrincipal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    return $currentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

Write-Host "=== [1/4] Checking Administrator Privileges ===" -ForegroundColor Cyan
if (-not (Test-IsAdmin)) {
    Write-Error "This script must be run as Administrator. Right-click PowerShell and select 'Run as Administrator'."
    exit 1
}
Write-Host "[OK] Running with Administrator privileges." -ForegroundColor Green

Write-Host "`n=== [2/4] Verifying Sysmon Installation & Service ===" -ForegroundColor Cyan
try {
    if (Test-Path $SysmonExePath) {
        Write-Host "[OK] Found Sysmon binary: $SysmonExePath" -ForegroundColor Green
    } else {
        Write-Warning "Sysmon binary not found at $SysmonExePath. Update -SysmonExePath if installed elsewhere."
    }

    if (Test-Path $SysmonConfigPath) {
        Write-Host "[OK] Found Sysmon config: $SysmonConfigPath" -ForegroundColor Green
    } else {
        Write-Warning "Sysmon config not found at $SysmonConfigPath."
    }

    $sysmonService = Get-Service -Name "Sysmon64", "Sysmon" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -eq $sysmonService) {
        Write-Warning "Sysmon service is not currently installed."
        if ((Test-Path $SysmonExePath) -and (Test-Path $SysmonConfigPath)) {
            Write-Host "Installing Sysmon with $SysmonConfigPath..." -ForegroundColor Yellow
            & $SysmonExePath -accepteula -i $SysmonConfigPath
            Write-Host "[OK] Sysmon installed." -ForegroundColor Green
        }
    } else {
        Write-Host "[OK] Service '$($sysmonService.Name)' status: $($sysmonService.Status)" -ForegroundColor Green
        if ($sysmonService.Status -ne "Running") {
            Start-Service -Name $sysmonService.Name
            Write-Host "[OK] Started $($sysmonService.Name)." -ForegroundColor Green
        }
    }
} catch {
    Write-Error "Failed while verifying Sysmon: $($_.Exception.Message)"
    exit 1
}

Write-Host "`n=== [3/4] Capping Sysmon Event Log to 20 MB ($MaxLogSizeBytes bytes) ===" -ForegroundColor Cyan
try {
    $channel = "Microsoft-Windows-Sysmon/Operational"
    & wevtutil.exe sl $channel "/ms:$MaxLogSizeBytes"
    if ($LASTEXITCODE -ne 0) {
        throw "wevtutil exited with code $LASTEXITCODE"
    }
    $logInfo = & wevtutil.exe gl $channel
    $maxSizeLine = ($logInfo | Select-String -Pattern "maxSize").ToString().Trim()
    Write-Host "[OK] Updated $channel -> $maxSizeLine" -ForegroundColor Green
} catch {
    Write-Error "Failed to cap Sysmon Event Log size: $($_.Exception.Message)"
    exit 1
}

Write-Host "`n=== [4/4] Checking Wazuh Manager Ports (1514 & 1515) on $WazuhServerHost ===" -ForegroundColor Cyan
foreach ($port in @(1514, 1515)) {
    try {
        $result = Test-NetConnection -ComputerName $WazuhServerHost -Port $port -WarningAction SilentlyContinue
        if ($result.TcpTestSucceeded) {
            Write-Host "[OK] Port $port is reachable on $WazuhServerHost." -ForegroundColor Green
        } else {
            Write-Warning "Port $port is NOT reachable on $WazuhServerHost yet. Start the Wazuh Docker stack first."
        }
    } catch {
        Write-Warning "Could not test port ${port}: $($_.Exception.Message)"
    }
}

Write-Host "`nHost verification complete." -ForegroundColor Cyan
