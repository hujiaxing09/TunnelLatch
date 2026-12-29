#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [ValidateRange(1,128)] [int] $ApplicationCount,
    [ValidateRange(10,300)] [int] $Seconds = 20,
    [switch] $SimulateCrash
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
Write-LabEvent 'restart-requested'
Start-Service -Name TunnelLatch
Write-LabEvent 'service-started'
Write-Warning 'Check packet captures and server logs independently. Filter count cannot establish containment.'
