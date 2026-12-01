<#
.SYNOPSIS
    Bulk user provisioning, group membership assignment, and NTFS home folder ACL setup for Active Directory or Local Windows accounts.

.DESCRIPTION
    Reads user records from a CSV file, creates accounts (in Active Directory or locally for standalone/workgroup hosts),
    assigns security groups, optionally creates a dedicated user folder, and grants NTFS Modify permissions exclusively to that user.
    Supports -WhatIf for safe dry-run testing before applying changes in production.

.EXAMPLE
    .\Import-UsersAndPermissions.ps1 -CsvPath ..\samples\users.sample.csv -Mode Local -HomeRoot C:\UserShares -WhatIf

.EXAMPLE
    .\Import-UsersAndPermissions.ps1 -CsvPath .\new_hires.csv -Mode AD -UserPrincipalSuffix "corp.example.local" -HomeRoot "\\srv-fs01\Users$"
#>

[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    [Parameter(Mandatory = $true, HelpMessage = "Path to input CSV file with user definitions.")]
    [ValidateScript({ Test-Path $_ -PathType Leaf })]
    [string]$CsvPath,

    [Parameter(Mandatory = $false)]
    [ValidateSet('AD', 'Local')]
    [string]$Mode = 'AD',

    [Parameter(Mandatory = $false, HelpMessage = "UPN domain suffix for Active Directory mode (e.g. corp.local).")]
    [string]$UserPrincipalSuffix = 'corp.example.local',

    [Parameter(Mandatory = $false, HelpMessage = "Optional root path to create per-user folders and apply NTFS permissions.")]
    [string]$HomeRoot,

    [Parameter(Mandatory = $false, HelpMessage = "Path to write execution log.")]
    [string]$LogPath = (Join-Path $PSScriptRoot "provisioning.log")
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Write-Log {
    param(
        [string]$Message,
        [ValidateSet('INFO', 'WARN', 'ERROR')]
        [string]$Level = 'INFO'
    )
    $line = "{0} [{1}] {2}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
    Write-Host $line -ForegroundColor ($(switch ($Level) { 'INFO' { 'Cyan' } 'WARN' { 'Yellow' } 'ERROR' { 'Red' } }))
    if (-not $WhatIfPreference) {
        Add-Content -Path $LogPath -Value $line -Encoding UTF8
    }
}

function New-RandomTemporaryPassword {
    param([int]$Length = 16)
    $upper   = 'ABCDEFGHJKLMNPQRSTUVWXYZ'.ToCharArray()
    $lower   = 'abcdefghijkmnopqrstuvwxyz'.ToCharArray()
    $digits  = '23456789'.ToCharArray()
    $symbols = '!@#$%&*+-=?'.ToCharArray()
    $all     = $upper + $lower + $digits + $symbols

    $chars = @(
        ($upper   | Get-Random -Count 2)
        ($lower   | Get-Random -Count 2)
        ($digits  | Get-Random -Count 2)
        ($symbols | Get-Random -Count 2)
        ($all     | Get-Random -Count ($Length - 8))
    )
    return -join ($chars | Sort-Object { Get-Random })
}

function Set-UserHomeDirectoryAcl {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][string]$FolderPath,
        [Parameter(Mandatory = $true)][string]$IdentityReference
    )

    if (-not (Test-Path -LiteralPath $FolderPath)) {
        if ($PSCmdlet.ShouldProcess($FolderPath, "Create user home directory")) {
            New-Item -Path $FolderPath -ItemType Directory -Force | Out-Null
            Write-Log "Created directory '$FolderPath'."
        }
    }

    if ($PSCmdlet.ShouldProcess($FolderPath, "Grant NTFS Modify rights to '$IdentityReference'")) {
        $acl = Get-Acl -LiteralPath $FolderPath
        $rights = [System.Security.AccessControl.FileSystemRights]::Modify
        $inheritance = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
        $propagation = [System.Security.AccessControl.PropagationFlags]::None
        $accessType = [System.Security.AccessControl.AccessControlType]::Allow

        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
            $IdentityReference, $rights, $inheritance, $propagation, $accessType
        )
        $acl.SetAccessRule($rule)
        Set-Acl -LiteralPath $FolderPath -AclObject $acl
        Write-Log "Applied NTFS Modify ACL for '$IdentityReference' on '$FolderPath'."
    }
}

if ($Mode -eq 'AD') {
    if (-not (Get-Module -ListAvailable -Name ActiveDirectory)) {
        throw "ActiveDirectory RSAT module is not installed on this machine. Run with -Mode Local to test on a non-domain workstation, or install RSAT."
    }
    Import-Module ActiveDirectory -ErrorAction Stop
}

$users = Import-Csv -Path $CsvPath
Write-Log "Loaded $($users.Count) user row(s) from '$CsvPath' (Mode: $Mode)."

$results = New-Object System.Collections.Generic.List[object]

foreach ($row in $users) {
    $sam   = $row.SamAccountName.Trim()
    $first = $row.FirstName.Trim()
    $last  = $row.LastName.Trim()
    $full  = "$first $last".Trim()
    $dept  = $row.Department
    $title = $row.Title
    $ou    = $row.OU
    $groupList = @()
    if (-not [string]::IsNullOrWhiteSpace($row.Groups)) {
        $groupList = $row.Groups -split '[;,]' | ForEach-Object { $_.Trim() } | Where-Object { $_ }
    }

    if ([string]::IsNullOrWhiteSpace($sam)) {
        Write-Log "Skipping row with empty SamAccountName ($full)." -Level WARN
        continue
    }

    try {
        $plainPass = New-RandomTemporaryPassword
        $securePass = ConvertTo-SecureString -String $plainPass -AsPlainText -Force
        $status = 'Skipped/WhatIf'

        if ($Mode -eq 'AD') {
            $existing = Get-ADUser -Filter "SamAccountName -eq '$sam'" -ErrorAction SilentlyContinue
            if ($null -ne $existing) {
                Write-Log "AD user '$sam' already exists. Checking group memberships only." -Level WARN
                $status = 'AlreadyExists'
            }
            elseif ($PSCmdlet.ShouldProcess("AD User '$sam' in '$ou'", "New-ADUser")) {
                New-ADUser `
                    -SamAccountName $sam `
                    -UserPrincipalName "$sam@$UserPrincipalSuffix" `
                    -Name $full `
                    -GivenName $first `
                    -Surname $last `
                    -DisplayName $full `
                    -Department $dept `
                    -Title $title `
                    -Path $ou `
                    -AccountPassword $securePass `
                    -ChangePasswordAtLogon $true `
                    -Enabled $true
                Write-Log "Created AD user '$sam' ($full)."
                $status = 'Created'
            }

            foreach ($grp in $groupList) {
                if ($PSCmdlet.ShouldProcess("AD Group '$grp'", "Add member '$sam'")) {
                    Add-ADGroupMember -Identity $grp -Members $sam -ErrorAction Stop
                    Write-Log "Added '$sam' to AD group '$grp'."
                }
            }

            if (-not [string]::IsNullOrWhiteSpace($HomeRoot)) {
                $userFolder = Join-Path -Path $HomeRoot -ChildPath $sam
                Set-UserHomeDirectoryAcl -FolderPath $userFolder -IdentityReference $sam
            }
        }
        else {
            $existingLocal = Get-LocalUser -Name $sam -ErrorAction SilentlyContinue
            if ($null -ne $existingLocal) {
                Write-Log "Local user '$sam' already exists. Checking local groups only." -Level WARN
                $status = 'AlreadyExists'
            }
            elseif ($PSCmdlet.ShouldProcess("Local User '$sam'", "New-LocalUser")) {
                New-LocalUser `
                    -Name $sam `
                    -FullName $full `
                    -Description "$title ($dept)" `
                    -Password $securePass `
                    -AccountNeverExpires
                Write-Log "Created local user '$sam' ($full)."
                $status = 'Created'
            }

            foreach ($grp in $groupList) {
                $localGrp = Get-LocalGroup -Name $grp -ErrorAction SilentlyContinue
                if ($null -eq $localGrp) {
                    Write-Log "Local group '$grp' does not exist on this host; skipping group assignment." -Level WARN
                    continue
                }
                if ($PSCmdlet.ShouldProcess("Local Group '$grp'", "Add member '$sam'")) {
                    Add-LocalGroupMember -Group $grp -Member $sam -ErrorAction SilentlyContinue
                    Write-Log "Added '$sam' to local group '$grp'."
                }
            }

            if (-not [string]::IsNullOrWhiteSpace($HomeRoot)) {
                $userFolder = Join-Path -Path $HomeRoot -ChildPath $sam
                Set-UserHomeDirectoryAcl -FolderPath $userFolder -IdentityReference "$env:COMPUTERNAME\$sam"
            }
        }

        $results.Add([PSCustomObject]@{
            SamAccountName = $sam
            FullName       = $full
            Mode           = $Mode
            Groups         = ($groupList -join ', ')
            Status         = $status
        })
    }
    catch {
        Write-Log "Failed processing '$sam': $($_.Exception.Message)" -Level ERROR
        $results.Add([PSCustomObject]@{
            SamAccountName = $sam
            FullName       = $full
            Mode           = $Mode
            Groups         = ($groupList -join ', ')
            Status         = "Error: $($_.Exception.Message)"
        })
    }
}

$results | Format-Table -AutoSize
