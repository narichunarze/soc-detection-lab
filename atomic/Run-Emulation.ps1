<#
.SYNOPSIS
    Runs the Atomic Red Team tests in emulation_plan.yaml one by one and logs when each ran.

.DESCRIPTION
    Use ONLY on an isolated lab VM that you own (snapshot it first). The script:
      1. checks prerequisites for each test (-GetPrereqs),
      2. runs the test and records start/end time in UTC,
      3. waits so Wazuh can process the events, then runs the test's cleanup.
    The CSV it writes is the input of `python -m soclab emulation`.

.EXAMPLE
    # From an elevated PowerShell on the lab VM
    Set-ExecutionPolicy -Scope Process Bypass
    .\Run-Emulation.ps1 -PlanPath .\emulation_plan.yaml -OutCsv .\emulation_log.csv
#>
param(
    [string]$PlanPath = "$PSScriptRoot\emulation_plan.yaml",
    [string]$OutCsv = "$PSScriptRoot\emulation_log.csv",
    [int]$WaitSeconds = 60,
    [string[]]$Only = @()
)

$ErrorActionPreference = "Stop"

if (-not (Get-Module -ListAvailable -Name powershell-yaml)) {
    Install-Module powershell-yaml -Scope CurrentUser -Force
}
Import-Module powershell-yaml
Import-Module "C:\AtomicRedTeam\invoke-atomicredteam\Invoke-AtomicRedTeam.psd1" -Force

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)

$plan = ConvertFrom-Yaml (Get-Content $PlanPath -Raw)
$rows = @()

foreach ($t in $plan.tests) {
    if ($Only.Count -gt 0 -and $t.guid -notin $Only -and $t.technique -notin $Only) { continue }
    if ($t.elevated -and -not $isAdmin) {
        Write-Warning "Skipping $($t.technique) '$($t.name)': needs an elevated session"
        continue
    }

    $common = @{ AtomicTechnique = $t.technique; TestGuids = $t.guid }
    if ($t.input_args) { $common.InputArgs = $t.input_args }

    Write-Host "`n=== $($t.technique) $($t.name) ===" -ForegroundColor Cyan
    Invoke-AtomicTest @common -GetPrereqs | Out-Null

    $start = (Get-Date).ToUniversalTime()
    $status = "executed"
    try {
        Invoke-AtomicTest @common -TimeoutSeconds 120
    } catch {
        $status = "error: $($_.Exception.Message)"
    }
    $end = (Get-Date).ToUniversalTime()

    Start-Sleep -Seconds $WaitSeconds
    try { Invoke-AtomicTest @common -Cleanup | Out-Null } catch { Write-Warning "Cleanup failed: $_" }

    $rows += [pscustomobject]@{
        technique = $t.technique
        guid      = $t.guid
        name      = $t.name
        host      = $env:COMPUTERNAME
        start_utc = $start.ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
        end_utc   = $end.ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
        status    = $status
    }
    $rows | Export-Csv -Path $OutCsv -NoTypeInformation -Encoding UTF8
}

Write-Host "`nLog written to $OutCsv. Copy it and the Wazuh alerts file to the lab repo, then run:"
Write-Host "  python -m soclab emulation --log $OutCsv --alerts alerts.json"
