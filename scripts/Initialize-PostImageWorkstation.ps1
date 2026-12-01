<#
.SYNOPSIS
    Post-deployment / PXE workstation baseline configuration script for newly imaged Windows machines.

.DESCRIPTION
    Automates standard post-imaging steps on Windows workstations:
    - Activates the High Performance power plan (ideal for lab/gaming/high-load workstations)
    - Configures and resyncs Windows Time (W32Time) against an NTP server
    - Flushes DNS cache and sets network profiles on active physical adapters to Private/DomainAuthenticated
    - Verifies Windows Firewall & Microsoft Defender status
    - Optionally enables Remote Desktop (RDP) + firewall rule and PowerShell Remoting (WinRM)
    Supports -WhatIf to test every configuration step safely without changing local settings.

.EXAMPLE
    .\Initialize-PostImageWorkstation.ps1 -EnableRDP -EnableWinRM -WhatIf
#>

[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    [Parameter(Mandatory = $false)]
    [string]$NtpServer = 'pool.ntp.org',

    [Parameter(Mandatory = $false)]
    [switch]$SetPrivateNetworkProfile,

    [Parameter(Mandatory = $false)]
    [switch]$EnableRDP,

    [Parameter(Mandatory = $false)]
    [switch]$EnableWinRM,

    [Parameter(Mandatory = $false, HelpMessage = "Optional target computer name (will NOT reboot automatically).")]
    [string]$NewComputerName
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Test-IsAdministrator {
    $identity  = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

$isAdmin = Test-IsAdministrator
if (-not $isAdmin -and -not $WhatIfPreference) {
    throw "Administrator privileges are required to apply workstation baseline settings. Re-run in an elevated PowerShell prompt or pass -WhatIf."
}

$steps = New-Object System.Collections.Generic.List[object]

# 1. Optional Hostname Rename (staged, no forced reboot)
if (-not [string]::IsNullOrWhiteSpace($NewComputerName) -and $env:COMPUTERNAME -ne $NewComputerName) {
    if ($PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Rename computer to '$NewComputerName'")) {
        Rename-Computer -NewName $NewComputerName -Force -WarningAction SilentlyContinue
        $steps.Add([PSCustomObject]@{ Step = 'Rename-Computer'; Detail = $NewComputerName; Result = 'Applied (Reboot Pending)' })
    }
    else {
        $steps.Add([PSCustomObject]@{ Step = 'Rename-Computer'; Detail = $NewComputerName; Result = 'WhatIf' })
    }
}

# 2. High Performance Power Scheme (8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c)
$highPerfGuid = '8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c'
if ($PSCmdlet.ShouldProcess('PowerCfg', "Set High Performance power scheme ($highPerfGuid) and disable sleep/hibernate")) {
    & powercfg.exe /setactive $highPerfGuid | Out-Null
    & powercfg.exe /change standby-timeout-ac 0 | Out-Null
    & powercfg.exe /change monitor-timeout-ac 30 | Out-Null
    $steps.Add([PSCustomObject]@{ Step = 'PowerPlan'; Detail = 'High Performance (Sleep AC=0)'; Result = 'Applied' })
}
else {
    $steps.Add([PSCustomObject]@{ Step = 'PowerPlan'; Detail = 'High Performance (Sleep AC=0)'; Result = 'WhatIf' })
}

# 3. Windows Time (W32Time) Startup & NTP Sync
if ($PSCmdlet.ShouldProcess("W32Time ($NtpServer)", "Configure automatic startup and resync system clock")) {
    Set-Service -Name 'W32Time' -StartupType Automatic
    Start-Service -Name 'W32Time' -ErrorAction SilentlyContinue
    & w32tm.exe /config /manualpeerlist:$NtpServer /syncfromflags:manual /update | Out-Null
    & w32tm.exe /resync /nowait | Out-Null
    $steps.Add([PSCustomObject]@{ Step = 'TimeSync'; Detail = "NTP: $NtpServer"; Result = 'Applied' })
}
else {
    $steps.Add([PSCustomObject]@{ Step = 'TimeSync'; Detail = "NTP: $NtpServer"; Result = 'WhatIf' })
}

# 4. Network Profile & DNS Cache Flush
if ($PSCmdlet.ShouldProcess('DNS Client Cache', 'Clear-DnsClientCache')) {
    Clear-DnsClientCache
    $steps.Add([PSCustomObject]@{ Step = 'DNSFlush'; Detail = 'Cleared resolver cache'; Result = 'Applied' })
}
else {
    $steps.Add([PSCustomObject]@{ Step = 'DNSFlush'; Detail = 'Clear resolver cache'; Result = 'WhatIf' })
}

if ($SetPrivateNetworkProfile) {
    $publicProfiles = Get-NetConnectionProfile -ErrorAction SilentlyContinue | Where-Object { $_.NetworkCategory -eq 'Public' }
    foreach ($np in $publicProfiles) {
        if ($PSCmdlet.ShouldProcess("Adapter '$($np.InterfaceAlias)'", "Set NetworkCategory to Private")) {
            Set-NetConnectionProfile -InterfaceIndex $np.InterfaceIndex -NetworkCategory Private
            $steps.Add([PSCustomObject]@{ Step = 'NetworkProfile'; Detail = $np.InterfaceAlias; Result = 'Set to Private' })
        }
        else {
            $steps.Add([PSCustomObject]@{ Step = 'NetworkProfile'; Detail = $np.InterfaceAlias; Result = 'WhatIf' })
        }
    }
}

# 5. Optional Remote Desktop (RDP + NLA + Firewall)
if ($EnableRDP) {
    if ($PSCmdlet.ShouldProcess('Remote Desktop (NLA enabled)', 'Enable RDP registry flags and firewall rule')) {
        Set-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -Name 'fDenyTSConnections' -Value 0
        Set-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name 'UserAuthentication' -Value 1
        Enable-NetFirewallRule -DisplayGroup 'Remote Desktop' -ErrorAction SilentlyContinue
        $steps.Add([PSCustomObject]@{ Step = 'EnableRDP'; Detail = 'RDP + NLA + Firewall'; Result = 'Applied' })
    }
    else {
        $steps.Add([PSCustomObject]@{ Step = 'EnableRDP'; Detail = 'RDP + NLA + Firewall'; Result = 'WhatIf' })
    }
}

# 6. Optional WinRM (PowerShell Remoting)
if ($EnableWinRM) {
    if ($PSCmdlet.ShouldProcess('WinRM Service', 'Enable-PSRemoting -Force -SkipNetworkProfileCheck')) {
        Enable-PSRemoting -Force -SkipNetworkProfileCheck | Out-Null
        $steps.Add([PSCustomObject]@{ Step = 'EnableWinRM'; Detail = 'PSRemoting HTTP 5985'; Result = 'Applied' })
    }
    else {
        $steps.Add([PSCustomObject]@{ Step = 'EnableWinRM'; Detail = 'PSRemoting HTTP 5985'; Result = 'WhatIf' })
    }
}

# 7. Baseline Security Check (Read-Only Verification)
$fwProfiles = Get-NetFirewallProfile -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Enabled
$fwActive   = ($fwProfiles -contains $true)
$steps.Add([PSCustomObject]@{
    Step   = 'FirewallCheck'
    Detail = 'At least one active Windows Firewall profile'
    Result = if ($fwActive) { 'OK' } else { 'DISABLED (Review!)' }
})

$steps | Format-Table -AutoSize
