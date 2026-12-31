#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
Checks that protection survives application updates, with the real service and
real connections. Creates a service, WFP rules, a trusted test certificate and
an MSIX package, and removes them at the end. Disposable machines only.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $Binaries,
    [Parameter(Mandatory)] [switch] $Disposable,
    # Also check that a running WSL 2 or Hyper-V machine does not hold up a rule.
    [switch] $WithVirtualMachine
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3
if (!$Disposable) { throw 'Only for a disposable machine.' }
if (Get-Service TunnelLatch -ErrorAction SilentlyContinue) { throw 'TunnelLatch is already installed.' }
$bin = (Resolve-Path -LiteralPath $Binaries).Path
$home_ = "$env:ProgramFiles\TunnelLatchUpdateTest"
$work = "$env:SystemDrive\TLUpdateTest"
foreach ($dir in $home_, $work) { if (Test-Path -LiteralPath $dir) { throw "$dir exists." } }
New-Item -ItemType Directory -Path $home_, $work | Out-Null
foreach ($exe in 'tlservice.exe', 'tlctl.exe', 'tlrecover.exe') { Copy-Item "$bin\$exe" $home_ }
$probe = "$bin\tlprobe.exe"
$script:failed = 0

function Ctl {
    $out = & "$home_\tlctl.exe" @args 2>&1 | Out-String
    if ($LASTEXITCODE) { throw "tlctl $args failed: $out" }
    $out
}
function Check([bool] $ok, [string] $what) {
    if ($ok) { Write-Host "  ok    $what" } else { Write-Host "  FAIL  $what"; $script:failed++ }
}
function Place([string] $path) {
    New-Item -ItemType Directory -Force -Path (Split-Path $path) | Out-Null
    Copy-Item -LiteralPath $probe -Destination $path
}
function Connects([string] $exe) {
    # No stderr redirection, Windows PowerShell would turn it into an error.
    $p = New-Object Diagnostics.Process
    $p.StartInfo = New-Object Diagnostics.ProcessStartInfo $exe, "--tree-probe leaf tcp $target"
    $p.StartInfo.UseShellExecute = $false
    $p.StartInfo.RedirectStandardOutput = $true
    $p.StartInfo.RedirectStandardError = $true
    $null = $p.Start()
    $text = $p.StandardOutput.ReadToEnd() + $p.StandardError.ReadToEnd()
    $p.WaitForExit()
    if ($p.ExitCode -eq 0 -and $text -match 'TCP connected') { return 'open' }
    if ($text -match '10013') { return 'blocked' }
    "error $text"
}
function Start-Idle([string] $exe) {
    # The probe waits for input that never comes.
    $info = New-Object Diagnostics.ProcessStartInfo $exe
    $info.UseShellExecute = $false
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = $true
    [Diagnostics.Process]::Start($info)
}
function Expect([string] $exe, [string] $result, [string] $what) {
    $found = Connects $exe
    Check ($found -eq $result) "$what is $result$(if ($found -ne $result) { ", found $found" })"
}

# The kernel completes connections up to the backlog, nobody has to accept.
$listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
$listener.Start(200)
$target = "127.0.0.1:$($listener.LocalEndpoint.Port)"
$old = $null
$imitation = $null
$short = $null
$replaced = $null
$twin = $null
$package = $null
$downloads = $null
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class TLFolders {
    static Guid Downloads = new Guid("374DE290-123F-4565-9164-39C4925E467B");
    [DllImport("shell32.dll", CharSet = CharSet.Unicode, PreserveSig = false)]
    static extern void SHSetKnownFolderPath(ref Guid id, uint flags, IntPtr token, string path);
    [DllImport("shell32.dll", CharSet = CharSet.Unicode, PreserveSig = false)]
    static extern void SHGetKnownFolderPath(ref Guid id, uint flags, IntPtr token, out IntPtr path);
    public static void Set(string path) { SHSetKnownFolderPath(ref Downloads, 0, IntPtr.Zero, path); }
    public static string Get() {
        IntPtr p;
        SHGetKnownFolderPath(ref Downloads, 0x4000, IntPtr.Zero, out p); // KF_FLAG_DONT_VERIFY
        try { return Marshal.PtrToStringUni(p); } finally { Marshal.FreeCoTaskMem(p); }
    }
}
'@
$certs = @()
# A package has to name the architecture of its programs.
$pe = [IO.File]::ReadAllBytes($probe)
$arch = switch ([BitConverter]::ToUInt16($pe, [BitConverter]::ToInt32($pe, 60) + 4)) {
    0x8664 { 'x64' }
    0xAA64 { 'arm64' }
    default { throw "Unexpected architecture $_" }
}
try {
    Write-Host 'Service with an adapter that is not present, so nothing gets a permit'
    & "$home_\tlctl.exe" check-clean
    if ($LASTEXITCODE) { throw 'Existing TunnelLatch rules.' }
    [IO.File]::WriteAllText("$home_\policy.toml", @'
version = 1
enabled = false
apps = []

[interface]
guid = "d1381089-d71d-4eb6-9b83-4e459c00f667"
description = "TL lab missing device"
kind = 53
'@)
    New-Service -Name TunnelLatch -BinaryPathName "`"$home_\tlservice.exe`"" -DependsOn BFE -StartupType Manual | Out-Null
    Start-Service TunnelLatch

    Write-Host 'Shared folders that a user has moved'
    $moved = "$work\Load"
    $tool = "$moved\Tool\tool.exe"
    Place "$moved\tool.exe"
    Place $tool
    Check ((Ctl scopes "$moved\tool.exe").Contains("`"$moved\*`"")) 'an ordinary folder is offered'
    # The service runs as SYSTEM and has to find the folder of this user.
    $downloads = [TLFolders]::Get()
    [TLFolders]::Set($moved)
    Check ([TLFolders]::Get() -eq $moved) 'Windows moved Downloads'
    Check (!(Ctl scopes "$moved\tool.exe").Contains("`"$moved\*`"")) 'Downloads is no longer offered'
    $refused = try { $null = Ctl cover "$moved\*" "$moved\tool.exe"; $false } catch { "$_".Contains($moved) }
    Check $refused 'service refuses the moved Downloads'
    $null = Ctl cover "$moved\Tool\*" $tool
    $null = Ctl remove 1
    # Many users move a folder with a link instead.
    cmd /d /c mklink /J "$work\Link" $moved | Out-Null
    [TLFolders]::Set("$work\Link")
    $refused = try { $null = Ctl cover "$moved\*" "$moved\tool.exe"; $false } catch { "$_".Contains($moved) }
    Check $refused 'service refuses the target of a linked Downloads'
    cmd /d /c rmdir "$work\Link"
    # The service cannot know this location, so it must not widen anything.
    $shell = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders'
    $value = '{374DE290-123F-4565-9164-39C4925E467B}'
    $saved = (Get-ItemProperty $shell).$value
    Set-ItemProperty $shell $value '%TLUNKNOWN%\Load' -Type ExpandString
    try {
        $refused = try { $null = Ctl cover "$moved\Tool\*" $tool; $false } catch { "$_".Contains('%TLUNKNOWN%') }
    } finally {
        # Windows itself cannot move a folder away from such a location.
        Set-ItemProperty $shell $value $saved -Type ExpandString
    }
    Check $refused 'service refuses to widen while a folder cannot be resolved'
    [TLFolders]::Set($downloads)
    $downloads = $null

    Write-Host 'EXE that installs every version into a new folder'
    $app = "$work\Editor"
    Place "$app\app-1.0\Editor.exe"
    Place "$work\Editor2\app-1.0\Editor.exe"
    Place "$work\Exact\app-1.0\Exact.exe"
    $scope = "$app\*"
    Check ((Ctl scopes "$app\app-1.0\Editor.exe").Contains("`"$scope`"  ")) 'install folder is recommended'
    foreach ($bad in "$work\Edit*", "$env:SystemDrive\TLUp*") {
        $refused = try { $null = Ctl cover $bad "$app\app-1.0\Editor.exe"; $false } catch { $true }
        Check $refused "service refuses $bad"
    }
    $null = Ctl cover $scope "$app\app-1.0\Editor.exe"
    $null = Ctl add "$work\Exact\app-1.0\Exact.exe"
    $old = Start-Process "$app\app-1.0\Editor.exe" -PassThru -WindowStyle Hidden
    Start-Sleep 1
    Expect "$app\app-1.0\Editor.exe" open 'before enabling'
    # Only its name is that of the process for a virtual machine.
    $fake = "$app\vmmemWSL"
    Place $fake
    $imitation = Start-Idle $fake
    Place "$app\Long Folder Name\Long Program Name.exe"
    $files = New-Object -ComObject Scripting.FileSystemObject
    $alias = $files.GetFile("$app\Long Folder Name\Long Program Name.exe").ShortPath
    if (!$alias.Contains('~')) { throw "This test needs 8.3 names on $env:SystemDrive" }
    $short = Start-Idle $alias
    # The same for a rule that covers one program only.
    $single = "$work\Single\Long Folder Name"
    Place "$single\Long Program Name.exe"
    Place "$single\Long Program Twin.exe"
    $null = Ctl add "$single\Long Program Name.exe"
    $singleAlias = $files.GetFile("$single\Long Program Name.exe").ShortPath
    $replaced = Start-Idle $singleAlias
    $twin = Start-Idle ($files.GetFile("$single\Long Program Twin.exe").ShortPath)
    $machines = @(Get-Process vmmem* | Where-Object Id -ne $imitation.Id)
    if ($WithVirtualMachine) { Check ($machines.Count -gt 0) 'a virtual machine is running' }
    $null = Ctl enable
    Expect "$app\app-1.0\Editor.exe" blocked 'version 1'
    $status = Ctl status
    Check ($status.Contains("editor.exe (PID $($old.Id))")) 'status names the instance that has to exit'
    Place "$app\app-2.0\Editor.exe"
    Place "$app\app-2.0\Updater.exe"
    Expect "$app\app-2.0\Editor.exe" blocked 'first connection of version 2'
    Expect "$app\app-2.0\Updater.exe" blocked 'new helper'
    Expect "$work\Editor2\app-1.0\Editor.exe" open 'other folder'
    Place "$work\Exact\app-2.0\Exact.exe"
    Expect "$work\Exact\app-1.0\Exact.exe" blocked 'exact path'
    Expect "$work\Exact\app-2.0\Exact.exe" open 'exact path after an update (known limit)'
    # Updaters move the file of a running program away and put a new one there.
    Move-Item "$app\app-1.0\Editor.exe" "$work\trash.tmp"
    Start-Sleep 6
    Check ((Ctl status).Contains("editor.exe (PID $($old.Id))")) 'still waits after the running file was moved away'
    Place "$app\app-1.0\Editor.exe"
    Stop-Process -Id $old.Id -Force
    $old.WaitForExit()
    Start-Sleep 6
    $status = Ctl status
    Check ($status.Contains("vmmemwsl (PID $($imitation.Id))")) 'a program called vmmemWSL is still waited for'
    Check ($status.Contains("(PID $($short.Id))")) 'an instance started by its 8.3 path is waited for'
    Expect $alias blocked 'first connection by an 8.3 path'
    # Another program gets the 8.3 names while the old instances keep running.
    foreach ($path in $singleAlias, $alias) {
        $folder = if ($path -eq $alias) { "$app\Long Folder Name" } else { $single }
        Move-Item "$folder\Long Program Name.exe" "$work\$([guid]::NewGuid()).tmp"
        Place "$folder\Long Program Zeta.exe"
        Place "$folder\Long Program Name.exe"
        Check ($files.GetFile("$folder\Long Program Zeta.exe").ShortPath -eq $path) 'the 8.3 name belongs to another program'
    }
    foreach ($step in 'running', 'restarted') {
        # Longer than several checks of the service.
        foreach ($i in 1..3) {
            Start-Sleep 5
            $status = Ctl status
            foreach ($p in $replaced, $short) { Check ($status.Contains("(PID $($p.Id))")) "still waits after its 8.3 name was reused, service $step" }
            Check (!$status.Contains("(PID $($twin.Id))")) 'the program next to it is not waited for'
        }
        # A new service has not seen the files as they were.
        if ($step -eq 'running') { Restart-Service TunnelLatch }
    }
    Expect "$single\Long Program Name.exe" blocked 'replaced program'
    Expect $singleAlias open 'the program that has the 8.3 name now'
    $twin.Kill(); $twin.WaitForExit()
    foreach ($machine in $machines) { Check (!$status.Contains("(PID $($machine.Id))")) "$($machine.ProcessName) is not waited for" }
    foreach ($p in $imitation, $short, $replaced) { $p.Kill(); $p.WaitForExit() }
    # A running LocalSystem service must be able to rule out every process.
    $wait = [Diagnostics.Stopwatch]::StartNew()
    do { Start-Sleep 1; $status = Ctl status } while ($status.Contains('(PID ') -and $wait.Elapsed.TotalSeconds -lt 20)
    Write-Host $status
    Check (!$status.Contains('(PID ')) 'waiting ends once the old instance exited'
    foreach ($machine in $machines) { Check ([bool](Get-Process -Id $machine.Id -ErrorAction SilentlyContinue)) "$($machine.ProcessName) kept running meanwhile" }
    Remove-Item -Recurse -LiteralPath "$app\app-1.0"
    Restart-Service TunnelLatch
    $status = Ctl status
    # A second line for a rule says why it has no permit.
    Check ([regex]::Matches($status, '(?m)^1  ').Count -eq 1) 'removing version 1 needs no new confirmation'
    Expect "$app\app-2.0\Editor.exe" blocked 'after a service restart'
    Stop-Service TunnelLatch
    Expect "$app\app-2.0\Editor.exe" blocked 'while the service is stopped'
    netsh wfp show boottimepolicy "file=$work\boot.xml" | Out-Null
    $hex = -join ([Text.Encoding]::Unicode.GetBytes("$($app.Substring(2))\".ToLowerInvariant()) | ForEach-Object { $_.ToString('x2') })
    $count = [regex]::Matches([IO.File]::ReadAllText("$work\boot.xml"), "<data>[0-9a-f]*$hex</data>").Count
    Check ($count -eq 4) "boot-time policy holds the folder ($count of 4 layers)"
    Start-Service TunnelLatch

    $kit = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\10.*\x64\makeappx.exe" -ErrorAction SilentlyContinue |
        Sort-Object FullName | Select-Object -Last 1 | ForEach-Object DirectoryName
    if (!$kit) { throw 'The Windows SDK is required for the MSIX part.' }
    Write-Host 'MSIX package'
    function New-Package([string] $name, [string] $publisher, [int] $version, [string] $alias) {
        $cert = $certs | Where-Object Subject -eq $publisher
        if (!$cert) {
            $cert = New-SelfSignedCertificate -Type Custom -Subject $publisher -KeyUsage DigitalSignature `
                -CertStoreLocation Cert:\LocalMachine\My -TextExtension '2.5.29.37={text}1.3.6.1.5.5.7.3.3', '2.5.29.19={text}'
            $script:certs += $cert
            Export-Certificate -Cert $cert -FilePath "$work\test.cer" | Out-Null
            Import-Certificate "$work\test.cer" -CertStoreLocation Cert:\LocalMachine\TrustedPeople | Out-Null
        }
        $source = "$work\$alias$version"
        Place "$source\main.exe"
        Place "$source\child\tlprobe.exe"
        [IO.File]::WriteAllBytes("$source\logo.png", [Convert]::FromBase64String('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=='))
        [IO.File]::WriteAllText("$source\AppxManifest.xml", @"
<?xml version="1.0" encoding="utf-8"?>
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10" xmlns:uap="http://schemas.microsoft.com/appx/manifest/uap/windows10" xmlns:uap3="http://schemas.microsoft.com/appx/manifest/uap/windows10/3" xmlns:desktop="http://schemas.microsoft.com/appx/manifest/desktop/windows10" xmlns:rescap="http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities" IgnorableNamespaces="uap uap3 desktop rescap">
  <Identity Name="$name" Publisher="$publisher" Version="$version.0.0.0" ProcessorArchitecture="$arch"/>
  <Properties><DisplayName>TunnelLatch update test</DisplayName><PublisherDisplayName>TunnelLatch</PublisherDisplayName><Logo>logo.png</Logo></Properties>
  <Dependencies><TargetDeviceFamily Name="Windows.Desktop" MinVersion="10.0.17763.0" MaxVersionTested="10.0.26100.0"/></Dependencies>
  <Resources><Resource Language="en-us"/></Resources>
  <Applications><Application Id="App" Executable="main.exe" EntryPoint="Windows.FullTrustApplication">
    <uap:VisualElements DisplayName="TunnelLatch update test" Description="Test" BackgroundColor="transparent" Square150x150Logo="logo.png" Square44x44Logo="logo.png"/>
    <Extensions><uap3:Extension Category="windows.appExecutionAlias" Executable="main.exe" EntryPoint="Windows.FullTrustApplication"><uap3:AppExecutionAlias><desktop:ExecutionAlias Alias="$alias.exe"/></uap3:AppExecutionAlias></uap3:Extension></Extensions>
  </Application></Applications>
  <Capabilities><rescap:Capability Name="runFullTrust"/></Capabilities>
</Package>
"@)
        $log = & "$kit\makeappx.exe" pack /o /d $source /p "$source.msix"
        if ($LASTEXITCODE) { throw "makeappx failed: $log" }
        $log = & "$kit\signtool.exe" sign /fd SHA256 /sm /s My /sha1 $cert.Thumbprint "$source.msix"
        if ($LASTEXITCODE) { throw "signtool failed: $log" }
        "$source.msix"
    }
    $name = 'TunnelLatch.UpdateTest'
    $publisher = 'CN=TunnelLatch update test'
    $apps = "$env:LOCALAPPDATA\Microsoft\WindowsApps"
    $alias = "$apps\tlupdate.exe"
    Add-AppxPackage (New-Package $name $publisher 1 tlupdate)
    $package = Get-AppxPackage $name
    Expect $alias open 'package before it is protected'
    $scope = "$(Split-Path $package.InstallLocation)\TunnelLatch.UpdateTest_*"
    Check ((Ctl scopes "$($package.InstallLocation)\main.exe").Contains("`"$scope`"")) 'all package versions are recommended'
    $null = Ctl cover $scope "$($package.InstallLocation)\main.exe"
    Expect $alias blocked 'package version 1'
    Add-AppxPackage (New-Package $name $publisher 2 tlupdate)
    $new = Get-AppxPackage $name
    Check ($new.InstallLocation -ne $package.InstallLocation) 'the update moved the package'
    $package = $new
    Expect $alias blocked 'first connection of package version 2'
    Add-AppxPackage (New-Package "${name}2" $publisher 1 tlsimilar)
    Expect "$apps\tlsimilar.exe" open 'package whose name only starts the same'
    # The user can have one package per name and publisher, so this one coexists.
    Add-AppxPackage (New-Package $name 'CN=Another publisher' 1 tlother)
    Expect "$apps\tlother.exe" blocked 'same package name of another publisher (known scope)'
    Restart-Service TunnelLatch
    Expect $alias blocked 'package after a service restart'
    Write-Host (Ctl status)

    Write-Host 'Removing the protection'
    $null = Ctl disable
    Expect $alias open 'package'
    Expect "$app\app-2.0\Editor.exe" open 'EXE'
} finally {
    if ($downloads) { [TLFolders]::Set($downloads) }
    foreach ($p in $old, $imitation, $short, $replaced, $twin) { if ($p -and !$p.HasExited) { Stop-Process -Id $p.Id -Force } }
    if (Get-Service TunnelLatch -ErrorAction SilentlyContinue) {
        Stop-Service TunnelLatch -ErrorAction Continue
        & "$home_\tlrecover.exe" cleanup --confirm
        & "$env:SystemRoot\System32\sc.exe" delete TunnelLatch | Out-Null
    }
    $listener.Stop()
    if ($package) { Get-AppxPackage "TunnelLatch.UpdateTest*" | Remove-AppxPackage }
    foreach ($cert in $certs) {
        foreach ($store in 'My', 'TrustedPeople') { Remove-Item "Cert:\LocalMachine\$store\$($cert.Thumbprint)" }
    }
    Remove-Item -Recurse -Force -LiteralPath $work
    Remove-Item -Recurse -Force -LiteralPath $home_
}
if ($script:failed) { throw "$script:failed checks failed." }
Write-Host 'All checks passed.'
