<#
.SYNOPSIS
    Audits inactive Active Directory or Local Windows user accounts and optionally disables stale accounts.

.DESCRIPTION
    Finds enabled accounts that have not logged on within -InactiveDays (or have never logged on and were created
    earlier than the threshold). Exports an audit CSV if -ReportPath is provided, and supports -DisableStale with -WhatIf.

.EXAMPLE
    .\Find-InactiveAccounts.ps1 -Mode Local -InactiveDays 60

.EXAMPLE
    .\Find-InactiveAccounts.ps1 -Mode AD -InactiveDays 90 -SearchBase "OU=Staff,DC=corp,DC=example,DC=local" -DisableStale -WhatIf
#>

[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $false)]
    [ValidateSet('AD', 'Local')]
    [string]$Mode = 'AD',

    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 3650)]
    [int]$InactiveDays = 90,

    [Parameter(Mandatory = $false, HelpMessage = "Optional AD DistinguishedName OU scope.")]
    [string]$SearchBase,

    [Parameter(Mandatory = $false, HelpMessage = "Account names to always exclude from disable actions.")]
    [string[]]$ExcludeAccounts = @('Administrator', 'Guest', 'DefaultAccount', 'WDAGUtilityAccount', 'krbtgt'),

    [Parameter(Mandatory = $false, HelpMessage = "Optional CSV output path for the audit report.")]
    [string]$ReportPath,

    [Parameter(Mandatory = $false, HelpMessage = "Disable matching stale accounts (respects -WhatIf).")]
    [switch]$DisableStale
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$cutoffDate = (Get-Date).AddDays(-$InactiveDays)
$staleList  = New-Object System.Collections.Generic.List[object]

if ($Mode -eq 'AD') {
    if (-not (Get-Module -ListAvailable -Name ActiveDirectory)) {
        throw "ActiveDirectory RSAT module is not installed. Use -Mode Local on standalone hosts or install RSAT."
    }
    Import-Module ActiveDirectory -ErrorAction Stop

    $adParams = @{
        Filter     = 'Enabled -eq $true'
        Properties = @('LastLogonDate', 'whenCreated', 'Department', 'Title', 'DistinguishedName')
    }
    if (-not [string]::IsNullOrWhiteSpace($SearchBase)) {
        $adParams['SearchBase'] = $SearchBase
    }

    $users = Get-ADUser @adParams
    foreach ($u in $users) {
        if ($ExcludeAccounts -contains $u.SamAccountName) { continue }

        $isStale = $false
        if ($null -ne $u.LastLogonDate) {
            $isStale = ($u.LastLogonDate -lt $cutoffDate)
        }
        else {
            $isStale = ($u.whenCreated -lt $cutoffDate)
        }

        if ($isStale) {
            $actionState = 'AuditOnly'
            if ($DisableStale) {
                if ($PSCmdlet.ShouldProcess("AD Account '$($u.SamAccountName)'", "Disable-ADAccount")) {
                    Disable-ADAccount -Identity $u.DistinguishedName
                    $actionState = 'Disabled'
                }
                else {
                    $actionState = 'WhatIf-Disable'
                }
            }

            $staleList.Add([PSCustomObject]@{
                AccountName   = $u.SamAccountName
                FullName      = $u.Name
                Mode          = 'AD'
                LastLogonDate = $u.LastLogonDate
                CreatedDate   = $u.whenCreated
                InactiveDays  = if ($u.LastLogonDate) { [int]((Get-Date) - $u.LastLogonDate).TotalDays } else { -1 }
                Action        = $actionState
            })
        }
    }
}
else {
    $localUsers = Get-LocalUser | Where-Object { $_.Enabled -eq $true }
    foreach ($lu in $localUsers) {
        if ($ExcludeAccounts -contains $lu.Name -or $lu.Name -eq $env:USERNAME) { continue }

        $isStale = ($null -eq $lu.LastLogon) -or ($lu.LastLogon -lt $cutoffDate)
        if ($isStale) {
            $actionState = 'AuditOnly'
            if ($DisableStale) {
                if ($PSCmdlet.ShouldProcess("Local Account '$($lu.Name)'", "Disable-LocalUser")) {
                    Disable-LocalUser -Name $lu.Name
                    $actionState = 'Disabled'
                }
                else {
                    $actionState = 'WhatIf-Disable'
                }
            }

            $staleList.Add([PSCustomObject]@{
                AccountName   = $lu.Name
                FullName      = $lu.FullName
                Mode          = 'Local'
                LastLogonDate = $lu.LastLogon
                CreatedDate   = $null
                InactiveDays  = if ($lu.LastLogon) { [int]((Get-Date) - $lu.LastLogon).TotalDays } else { -1 }
                Action        = $actionState
            })
        }
    }
}

if (-not [string]::IsNullOrWhiteSpace($ReportPath)) {
    $parentDir = Split-Path -Path $ReportPath -Parent
    if ($parentDir -and -not (Test-Path -LiteralPath $parentDir)) {
        New-Item -Path $parentDir -ItemType Directory -Force | Out-Null
    }
    $staleList | Export-Csv -Path $ReportPath -NoTypeInformation -Encoding UTF8
    Write-Host "Saved audit report ($($staleList.Count) account(s)) to '$ReportPath'." -ForegroundColor Green
}

if ($staleList.Count -eq 0) {
    Write-Host "No enabled accounts inactive for more than $InactiveDays day(s) were found." -ForegroundColor Green
}
else {
    $staleList | Format-Table -AutoSize
}
