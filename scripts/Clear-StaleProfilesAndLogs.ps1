<#
.SYNOPSIS
    Cleans stale Windows user profiles, expired application/system logs, and temporary cache files.

.DESCRIPTION
    Safely identifies unloaded non-special user profiles older than -ProfileStaleDays via CIM (Win32_UserProfile),
    purges log files older than -LogRetentionDays in specified directories, and cleans old Windows Temp items.
    Supports -WhatIf to preview exact space and targets before deletion.

.EXAMPLE
    .\Clear-StaleProfilesAndLogs.ps1 -ProfileStaleDays 45 -LogRetentionDays 14 -LogDirectories "C:\Logs" -WhatIf
#>

[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $false)]
    [ValidateRange(7, 3650)]
    [int]$ProfileStaleDays = 60,

    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 3650)]
    [int]$LogRetentionDays = 30,

    [Parameter(Mandatory = $false, HelpMessage = "Directories to purge old .log/.etl/.bak files from.")]
    [string[]]$LogDirectories = @("$env:SystemRoot\Logs\CBS"),

    [Parameter(Mandatory = $false, HelpMessage = "Skip user profile cleanup and clean logs/temp only.")]
    [switch]$SkipProfiles,

    [Parameter(Mandatory = $false, HelpMessage = "Profile folder names to never remove.")]
    [string[]]$ExcludeProfileNames = @('Administrator', 'Public', 'Default')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Continue'

$profileCutoff = (Get-Date).AddDays(-$ProfileStaleDays)
$logCutoff     = (Get-Date).AddDays(-$LogRetentionDays)
$summary       = New-Object System.Collections.Generic.List[object]

# 1. Stale User Profiles (CIM Win32_UserProfile)
if (-not $SkipProfiles) {
    $profiles = Get-CimInstance -ClassName Win32_UserProfile | Where-Object {
        -not $_.Special -and -not $_.Loaded -and $_.LocalPath
    }

    foreach ($prof in $profiles) {
        $leafName = Split-Path -Path $prof.LocalPath -Leaf
        if ($ExcludeProfileNames -contains $leafName -or $leafName -eq $env:USERNAME) {
            continue
        }

        $lastUse = $prof.LastUseTime
        if ($null -eq $lastUse -and (Test-Path -LiteralPath $prof.LocalPath)) {
            $lastUse = (Get-Item -LiteralPath $prof.LocalPath -Force).LastWriteTime
        }

        if ($null -ne $lastUse -and $lastUse -lt $profileCutoff) {
            if ($PSCmdlet.ShouldProcess($prof.LocalPath, "Remove unloaded user profile (LastUse: $lastUse)")) {
                Remove-CimInstance -InputObject $prof -ErrorAction SilentlyContinue
                $state = 'Removed'
            }
            else {
                $state = 'WhatIf'
            }

            $summary.Add([PSCustomObject]@{
                Category = 'UserProfile'
                Target   = $prof.LocalPath
                AgeDays  = [int]((Get-Date) - $lastUse).TotalDays
                Status   = $state
            })
        }
    }
}

# 2. Old Log Files (.log, .etl, .bak, .old)
foreach ($dir in $LogDirectories) {
    if (-not (Test-Path -LiteralPath $dir)) { continue }

    $oldLogs = Get-ChildItem -LiteralPath $dir -Recurse -File -Include '*.log', '*.etl', '*.bak', '*.old' -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTime -lt $logCutoff }

    foreach ($file in $oldLogs) {
        if ($PSCmdlet.ShouldProcess($file.FullName, "Delete expired log file ($([math]::Round($file.Length / 1MB, 2)) MB)")) {
            Remove-Item -LiteralPath $file.FullName -Force -ErrorAction SilentlyContinue
            $state = 'Deleted'
        }
        else {
            $state = 'WhatIf'
        }

        $summary.Add([PSCustomObject]@{
            Category = 'ExpiredLog'
            Target   = $file.FullName
            AgeDays  = [int]((Get-Date) - $file.LastWriteTime).TotalDays
            Status   = $state
        })
    }
}

# 3. Stale System Temp Files (>7 days)
$tempPath   = "$env:SystemRoot\Temp"
$tempCutoff = (Get-Date).AddDays(-7)
if (Test-Path -LiteralPath $tempPath) {
    $staleTemp = Get-ChildItem -LiteralPath $tempPath -File -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTime -lt $tempCutoff }

    foreach ($tmp in $staleTemp) {
        if ($PSCmdlet.ShouldProcess($tmp.FullName, "Delete stale temp file")) {
            Remove-Item -LiteralPath $tmp.FullName -Force -ErrorAction SilentlyContinue
            $state = 'Deleted'
        }
        else {
            $state = 'WhatIf'
        }

        $summary.Add([PSCustomObject]@{
            Category = 'SystemTemp'
            Target   = $tmp.FullName
            AgeDays  = [int]((Get-Date) - $tmp.LastWriteTime).TotalDays
            Status   = $state
        })
    }
}

if ($summary.Count -eq 0) {
    Write-Host "Nothing matched cleanup retention thresholds." -ForegroundColor Green
}
else {
    $summary | Select-Object -First 50 | Format-Table -AutoSize
    Write-Host "Total items processed: $($summary.Count)" -ForegroundColor Cyan
}
