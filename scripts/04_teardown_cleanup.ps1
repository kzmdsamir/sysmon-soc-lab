<#
.SYNOPSIS
    Safely stops the Wazuh Docker stack, optionally prunes unused Docker volumes,
    and optionally clears local Sysmon test logs.
.EXAMPLE
    .\scripts\04_teardown_cleanup.ps1
    .\scripts\04_teardown_cleanup.ps1 -RemoveVolumes -ClearSysmonLogs
#>

[CmdletBinding()]
param(
    [switch]$RemoveVolumes,
    [switch]$ClearSysmonLogs
)

$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")

Write-Host "=== Sysmon-to-SIEM Lab Teardown & Cleanup ===" -ForegroundColor Cyan

try {
    Push-Location $RepoRoot
    if ($RemoveVolumes) {
        Write-Host "[1/3] Stopping containers and removing Docker volumes..." -ForegroundColor Yellow
        & docker compose down -v
    } else {
        Write-Host "[1/3] Stopping containers (keeping volumes intact)..." -ForegroundColor Yellow
        & docker compose down
    }
    Write-Host "[OK] Docker stack stopped." -ForegroundColor Green
} catch {
    Write-Error "Docker teardown failed: $($_.Exception.Message)"
} finally {
    Pop-Location
}

if ($RemoveVolumes) {
    try {
        Write-Host "`n[2/3] Pruning dangling Docker volumes..." -ForegroundColor Yellow
        & docker volume prune -f
        Write-Host "[OK] Unused volumes pruned." -ForegroundColor Green
    } catch {
        Write-Warning "Volume prune warning: $($_.Exception.Message)"
    }
} else {
    Write-Host "`n[2/3] Skipping volume prune (pass -RemoveVolumes to reclaim all index storage)." -ForegroundColor DarkGray
}

if ($ClearSysmonLogs) {
    try {
        Write-Host "`n[3/3] Clearing local Microsoft-Windows-Sysmon/Operational Event Log..." -ForegroundColor Yellow
        & wevtutil.exe cl Microsoft-Windows-Sysmon/Operational
        if ($LASTEXITCODE -ne 0) {
            throw "wevtutil cl failed (run PowerShell as Administrator)."
        }
        Write-Host "[OK] Sysmon Event Log cleared." -ForegroundColor Green
    } catch {
        Write-Warning "Could not clear Sysmon logs: $($_.Exception.Message)"
    }
} else {
    Write-Host "`n[3/3] Keeping local Sysmon logs (pass -ClearSysmonLogs as Admin to clear)." -ForegroundColor DarkGray
}

Write-Host "`nCleanup complete." -ForegroundColor Cyan
