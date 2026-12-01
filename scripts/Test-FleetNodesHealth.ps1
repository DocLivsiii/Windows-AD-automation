<#
.SYNOPSIS
    Checks network reachability, management ports, disk free space, memory, uptime, and critical services across Windows nodes.

.DESCRIPTION
    Accepts an array of hostnames/IPs or a text file (-NodesFile), verifies ICMP reachability and TCP ports (RDP 3389, WinRM 5985, SMB 445),
    and queries local or remote CIM metrics (OS uptime, free RAM, C: free disk percentage, and critical Windows services).

.EXAMPLE
    .\Test-FleetNodesHealth.ps1 -ComputerName localhost

.EXAMPLE
    .\Test-FleetNodesHealth.ps1 -NodesFile ..\samples\nodes.sample.txt -ExportCsv .\fleet_health.csv
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string[]]$ComputerName = @('localhost'),

    [Parameter(Mandatory = $false, HelpMessage = "Optional text file with one hostname/IP per line.")]
    [ValidateScript({ Test-Path $_ -PathType Leaf })]
    [string]$NodesFile,

    [Parameter(Mandatory = $false)]
    [string[]]$CriticalServices = @('EventLog', 'Dnscache', 'LanmanWorkstation', 'W32Time'),

    [Parameter(Mandatory = $false)]
    [int]$MinFreeDiskPercent = 15,

    [Parameter(Mandatory = $false)]
    [string]$ExportCsv
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Continue'

function Test-TcpPortFast {
    param(
        [string]$TargetHost,
        [int]$Port,
        [int]$TimeoutMs = 600
    )
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $async = $client.BeginConnect($TargetHost, $Port, $null, $null)
        if ($async.AsyncWaitHandle.WaitOne($TimeoutMs, $false) -and $client.Connected) {
            $client.EndConnect($async)
            return $true
        }
        return $false
    }
    catch {
        return $false
    }
    finally {
        $client.Close()
    }
}

$targets = New-Object System.Collections.Generic.List[string]
if (-not [string]::IsNullOrWhiteSpace($NodesFile)) {
    Get-Content -Path $NodesFile | ForEach-Object {
        $line = $_.Trim()
        if ($line -and -not $line.StartsWith('#')) {
            $targets.Add($line)
        }
    }
}
else {
    foreach ($c in $ComputerName) { $targets.Add($c) }
}

$report = New-Object System.Collections.Generic.List[object]

foreach ($node in $targets) {
    $isLocal = ($node -in @('localhost', '127.0.0.1', '::1', $env:COMPUTERNAME))
    $pingOk  = Test-Connection -ComputerName $node -Count 1 -Quiet -ErrorAction SilentlyContinue

    $rdpOpen   = Test-TcpPortFast -TargetHost $node -Port 3389
    $smbOpen   = Test-TcpPortFast -TargetHost $node -Port 445
    $winrmOpen = Test-TcpPortFast -TargetHost $node -Port 5985

    $uptimeDays   = $null
    $freeRamMB    = $null
    $freeDiskPct  = $null
    $stoppedSvcs  = 'N/A'
    $healthStatus = if ($pingOk) { 'ONLINE' } else { 'OFFLINE' }

    if ($pingOk -and ($isLocal -or $winrmOpen)) {
        try {
            $cimArgs = @{}
            if (-not $isLocal) { $cimArgs['ComputerName'] = $node }

            $os   = Get-CimInstance -ClassName Win32_OperatingSystem @cimArgs -ErrorAction Stop
            $disk = Get-CimInstance -ClassName Win32_LogicalDisk -Filter "DeviceID='C:'" @cimArgs -ErrorAction Stop
            $svcs = Get-CimInstance -ClassName Win32_Service @cimArgs -ErrorAction Stop |
                Where-Object { $CriticalServices -contains $_.Name }

            $uptimeDays  = [math]::Round(((Get-Date) - $os.LastBootUpTime).TotalDays, 1)
            $freeRamMB   = [math]::Round($os.FreePhysicalMemory / 1024, 0)
            if ($disk.Size -gt 0) {
                $freeDiskPct = [math]::Round(($disk.FreeSpace / $disk.Size) * 100, 1)
            }

            $down = @($svcs | Where-Object { $_.State -ne 'Running' } | Select-Object -ExpandProperty Name)
            $stoppedSvcs = if ($down.Count -eq 0) { 'None' } else { $down -join ',' }

            if (($null -ne $freeDiskPct -and $freeDiskPct -lt $MinFreeDiskPercent) -or $down.Count -gt 0) {
                $healthStatus = 'WARNING'
            }
        }
        catch {
            $stoppedSvcs = 'CIM-Unreachable'
        }
    }

    $report.Add([PSCustomObject]@{
        Node          = $node
        Status        = $healthStatus
        Ping          = $pingOk
        SMB445        = $smbOpen
        RDP3389       = $rdpOpen
        WinRM5985     = $winrmOpen
        UptimeDays    = $uptimeDays
        FreeRamMB     = $freeRamMB
        DiskCFreePct  = $freeDiskPct
        StoppedCritSvc = $stoppedSvcs
    })
}

$report | Format-Table -AutoSize

if (-not [string]::IsNullOrWhiteSpace($ExportCsv)) {
    $report | Export-Csv -Path $ExportCsv -NoTypeInformation -Encoding UTF8
    Write-Host "Exported fleet health report to '$ExportCsv'." -ForegroundColor Green
}
