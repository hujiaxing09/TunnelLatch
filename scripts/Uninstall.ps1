#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param([switch] $RemoveProtection, [string] $InstallDir)
$ErrorActionPreference = 'Stop'
if (!$RemoveProtection) { throw 'This removes the persistent deny rules and local policy. Specify -RemoveProtection to continue.' }
if (-not [Environment]::Is64BitProcess) { throw 'Use 64-bit PowerShell.' }
$arp = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\TunnelLatch'
$location = Get-ItemPropertyValue -LiteralPath $arp -Name InstallLocation -ErrorAction SilentlyContinue
$registered = Get-ItemPropertyValue -LiteralPath $arp -Name RuntimeDirectory -ErrorAction SilentlyContinue
if (!$registered) { $registered = $location }
if (!$InstallDir) {
    $image = Get-ItemPropertyValue -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\TunnelLatch' -Name ImagePath -ErrorAction SilentlyContinue
    $InstallDir = if ($registered) { $registered }
        elseif ($image -match '^"([a-z]:\\.+)\\tlservice\.exe"$') { $Matches[1] }
        else { Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'TunnelLatch' }
}
$folder = [IO.Path]::GetFullPath($InstallDir).TrimEnd('\')
if (($registered -and $registered -ne $folder) -or $folder -notmatch '^[a-z]:\\.') {
    throw 'Uninstaller path does not match the installation.'
}
$dir = Get-Item -LiteralPath $folder
if (-not $dir.PSIsContainer -or ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Unexpected installation path.'
}
$recovery = Join-Path $folder 'tlrecover.exe'
$ui = Join-Path $folder 'TunnelLatch.exe'
if (Get-Process -Name TunnelLatch,tlprobe -ErrorAction SilentlyContinue | Where-Object { $_.Path -in $ui,(Join-Path $folder 'tlprobe.exe') }) {
    throw 'Close the TunnelLatch window (or exit from the tray) and tlprobe before uninstalling.'
}
$files = 'TunnelLatch.exe','THIRD_PARTY.txt'
if (-not (Test-Path -LiteralPath $recovery -PathType Leaf)) { throw 'Restore the recovery tool first.' }
if (Test-Path -LiteralPath (Join-Path $folder 'driver-build.json')) {
    throw 'Use the uninstaller that came with the previous installation.'
}
$service = Get-Service -Name TunnelLatch -ErrorAction SilentlyContinue
if ($service) {
    $path = Get-ItemPropertyValue -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\TunnelLatch' -Name ImagePath
    $expected = '"' + (Join-Path $folder 'tlservice.exe') + '"'
    if ($path -ne $expected) { throw 'Service image mismatch.' }
    Stop-Service -Name TunnelLatch -ErrorAction Stop
    $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
    $service.Dispose()
}
& $recovery cleanup --confirm
if ($LASTEXITCODE -ne 0) { throw 'Cleanup failed. Service stopped, recovery tool and configuration retained.' }
& (Join-Path $folder 'tlctl.exe') check-clean
if ($LASTEXITCODE -ne 0) { throw 'WFP cleanup could not be verified. Files retained.' }
if ($service) {
    & "$env:SystemRoot\System32\sc.exe" delete TunnelLatch
    if ($LASTEXITCODE -ne 0) { throw 'SCM removal failed. Files retained.' }
}
$files += 'tlservice.exe','tlprobe.exe','policy.tmp','worker.lock','policy.toml','tlctl.exe','tlrecover.exe'
$logDir = Join-Path $folder 'log'
if ((Test-Path -LiteralPath $logDir -PathType Container) -and
    !((Get-Item -LiteralPath $logDir).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    foreach ($name in 'install.log','events.log','previous.log','ui.log','ui-previous.log') {
        $item = Join-Path $logDir $name
        if (Test-Path -LiteralPath $item -PathType Leaf) { Remove-Item -LiteralPath $item -Force }
    }
    if (!(Get-ChildItem -LiteralPath $logDir -Force)) { [IO.Directory]::Delete($logDir, $false) }
}
$task = Get-ScheduledTask -TaskName 'TunnelLatch UI' -TaskPath '\' -ErrorAction SilentlyContinue
if ($task -and $task.Actions.Execute -eq $ui) { $task | Unregister-ScheduledTask -Confirm:$false }
$link = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'TunnelLatch.lnk'
if ((Test-Path -LiteralPath $link) -and ((New-Object -ComObject WScript.Shell).CreateShortcut($link).TargetPath -eq $ui)) {
    Remove-Item -LiteralPath $link
}
$prefs = 'HKCU:\Software\TunnelLatch'
if (Test-Path -LiteralPath $prefs) {
    Remove-ItemProperty -LiteralPath $prefs -Name Dark,Tray,CloseToTray -ErrorAction SilentlyContinue
    $key = Get-Item -LiteralPath $prefs
    if (!$key.ValueCount -and !$key.SubKeyCount) { Remove-Item -LiteralPath $prefs }
}
# Keep the uninstaller available if an application file is still in use.
foreach ($name in ($files + @('Uninstall.exe','Uninstall.ps1'))) {
    $item = Join-Path $folder $name
    if (Test-Path -LiteralPath $item -PathType Leaf) { Remove-Item -LiteralPath $item -Force }
}
function Remove-InstallJunction([string] $Path, [string] $Target) {
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if ($item.LinkType -eq 'Junction' -and @($item.Target)[0] -eq $Target) {
        [IO.Directory]::Delete($Path, $false)
    }
}

if ($location -and $location -ne $folder) { Remove-InstallJunction $location $folder }
if (-not (Get-ChildItem -LiteralPath $folder -Force)) {
    [IO.Directory]::Delete($folder, $false)
} else {
    Write-Warning 'Unrecognized files retained in the installation folder.'
}
if ($registered -eq $folder) {
    Remove-Item -LiteralPath $arp
}
Write-Output 'TunnelLatch removed.'
