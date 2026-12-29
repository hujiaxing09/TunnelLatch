#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [ValidateRange(1,128)] [int] $ApplicationCount,
    [ValidateRange(10,300)] [int] $Seconds = 20,
    [switch] $SimulateCrash,
    # Crash once and check that SCM brings the service back by itself.
    [switch] $AutoRecovery
)
$ErrorActionPreference = 'Stop'
$service = Get-CimInstance -ClassName Win32_Service -Filter "Name='TunnelLatch'"
if (-not $service -or $service.State -ne 'Running') { throw 'TunnelLatch is not running.' }
$folder = Split-Path -Parent $service.PathName.Trim('"')
$image = Join-Path $folder 'tlservice.exe'
$proc = Get-Process -Id $service.ProcessId
if ($proc.Path -ne $image -or $service.PathName.Trim('"') -ne $image) {
    throw 'Installed service identity did not match.'
}
$status = & (Join-Path $folder 'tlctl.exe') status
if ($LASTEXITCODE -ne 0 -or $status -notcontains 'enabled = true') { throw 'Enable protection for lab applications first.' }
function Write-LabEvent([string] $EventName) {
    [ordered]@{ event = $EventName; time = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000.0 } |
        ConvertTo-Json -Compress
}
if ($AutoRecovery) {
    Write-LabEvent 'loss-requested'
    $proc.Kill()
    if (-not $proc.WaitForExit(15000)) { throw 'Service process did not exit.' }
    Write-LabEvent 'service-down'
    $deadline = [DateTime]::UtcNow.AddSeconds(150)
    do {
        if ([DateTime]::UtcNow -gt $deadline) { throw 'SCM did not restart the service.' }
        Start-Sleep -Milliseconds 500
        $now = Get-CimInstance -ClassName Win32_Service -Filter "Name='TunnelLatch'"
    } until ($now.State -eq 'Running' -and $now.ProcessId -ne $service.ProcessId)
    Write-LabEvent 'service-recovered'
    # A requested stop must stay stopped for longer than the first delay.
    Stop-Service -Name TunnelLatch
    Start-Sleep -Seconds 15
    if ((Get-Service -Name TunnelLatch).Status -ne 'Stopped') { throw 'SCM restarted a requested stop.' }
    Start-Service -Name TunnelLatch
    Write-LabEvent 'service-started'
    return
}
# SCM restarts a crashed service after 5 seconds. Disabled holds it off for the
# observation window without changing the recovery settings.
Set-Service -Name TunnelLatch -StartupType Disabled
try {
    Write-LabEvent 'loss-requested'
    if ($SimulateCrash) {
        # Only the verified TunnelLatch service process in a disposable test machine.
        $proc.Kill()
    } else {
        Stop-Service -Name TunnelLatch
    }
    if (-not $proc.WaitForExit(15000)) { throw 'Service process did not exit.' }
    (Get-Service -Name TunnelLatch).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(15))
    Write-LabEvent 'service-down'
    $audit = & (Join-Path $folder 'tlrecover.exe') audit
    $expected = 4 * $ApplicationCount
    if ($LASTEXITCODE -ne 0 -or $audit -ne "persistent=$expected boot=$expected") {
        throw 'Unexpected persistent or boot filter count. Service left stopped for investigation.'
    }
    Start-Sleep -Seconds $Seconds
} finally {
    Set-Service -Name TunnelLatch -StartupType Automatic
}
Write-LabEvent 'restart-requested'
Start-Service -Name TunnelLatch
Write-LabEvent 'service-started'
Write-Warning 'Check packet captures and server logs independently. Filter count cannot establish containment.'
