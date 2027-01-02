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
. "$PSScriptRoot\TestPackage.ps1"
function Check([bool] $ok, [string] $what) {
    if ($ok) { Write-Host "  ok    $what" } else { Write-Host "  FAIL  $what"; $script:failed++ }
}
function Place([string] $path) {
    New-Item -ItemType Directory -Force -Path (Split-Path $path) | Out-Null
    Copy-Item -LiteralPath $probe -Destination $path
}
function Connects([string] $exe) {
    # Windows links the alias of an updated package a moment later.
    foreach ($i in 1..60) { if (Test-Path -LiteralPath $exe) { break }; Start-Sleep -Milliseconds 250 }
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
function Get-ShortPath([string] $file) { (New-Object -ComObject Scripting.FileSystemObject).GetFile($file).ShortPath }
function Move-Alias($case) {
    # The program keeps its 8.3 name in another folder, and the one above does
    # not change. A copy that brings all its old times along gets the 8.3 path,
    # then the new version arrives.
    $folder = $case.Folder
    Move-Item "$folder\Long Program Name.exe" "$($case.Backup)\Long Program Name.exe"
    robocopy "$work\Old" $folder 'Long Program Zeta.exe' /COPY:DAT | Out-Null
    Place "$folder\Long Program Name.exe"
    $leaf = Split-Path -Leaf $case.Alias
    Check ((Get-ShortPath "$folder\Long Program Zeta.exe") -eq $case.Alias) "$($case.Name): the 8.3 path belongs to another program"
    Check ((Split-Path -Leaf (Get-ShortPath "$($case.Backup)\Long Program Name.exe")) -eq $leaf) "$($case.Name): the moved file kept its 8.3 name"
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
$cases = @()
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
    # Old instances that were started by their 8.3 path.
    Place "$work\Old\Long Program Zeta.exe"
    $cases = foreach ($case in @(
            @{ Name = 'one program, moved before'; Folder = "$work\Single\Long Folder Name"; Before = $true }
            @{ Name = 'one program, moved after'; Folder = "$work\Second\Long Folder Name"; Before = $false }
            @{ Name = 'folder, moved before'; Folder = "$app\First\Long Folder Name"; Before = $true }
            @{ Name = 'folder, moved after'; Folder = "$app\Long Folder Name"; Before = $false })) {
        $backup = "$work\Backup\$($case.Name)"
        New-Item -ItemType Directory $backup | Out-Null
        $folder = $case.Folder
        Place "$folder\Long Program Name.exe"
        Place "$folder\Long Program Twin.exe"
        $alias = Get-ShortPath "$folder\Long Program Name.exe"
        if (!$alias.Contains('~')) { throw "This test needs 8.3 names on $env:SystemDrive" }
        $single = !$folder.StartsWith($app)
        if ($single) { $null = Ctl add "$folder\Long Program Name.exe" }
        Start-Sleep -Milliseconds 100
        [pscustomobject] @{
            Name = $case.Name; Folder = $folder; Before = $case.Before; Single = $single; Alias = $alias; Backup = $backup
            Old = Start-Idle $alias
            # The status names six processes at most, so not too many can run.
            Twin = if ($single) { Start-Idle (Get-ShortPath "$folder\Long Program Twin.exe") }
        }
    }
    foreach ($case in $cases) { if ($case.Before) { Move-Alias $case } }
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
    foreach ($case in $cases) { Check ($status.Contains("(PID $($case.Old.Id))")) "$($case.Name): the old instance is waited for" }
    foreach ($case in $cases) { if (!$case.Before) { Expect $case.Alias blocked "$($case.Name): first connection by the 8.3 path"; Move-Alias $case } }
    foreach ($step in 'running', 'restarted') {
        # Longer than several checks of the service.
        foreach ($i in 1..3) {
            Start-Sleep 5
            $status = Ctl status
            foreach ($case in $cases) {
                Check ($status.Contains("(PID $($case.Old.Id))")) "$($case.Name): still waits, service $step"
                if ($case.Single) { Check (!$status.Contains("(PID $($case.Twin.Id))")) "$($case.Name): the program next to it is not waited for" }
            }
        }
        # A new service has not seen the files as they were.
        if ($step -eq 'running') { Restart-Service TunnelLatch }
    }
    foreach ($case in $cases) {
        Expect "$($case.Folder)\Long Program Name.exe" blocked "$($case.Name): new version"
        if ($case.Single) { Expect $case.Alias open "$($case.Name): the program that has the 8.3 path now" }
    }
    foreach ($machine in $machines) { Check (!$status.Contains("(PID $($machine.Id))")) "$($machine.ProcessName) is not waited for" }
    foreach ($p in @($imitation) + @($cases | ForEach-Object { $_.Old; if ($_.Twin) { $_.Twin } })) { $p.Kill(); $p.WaitForExit() }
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

    Write-Host 'MSIX package'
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
    $rule = "$($package.InstallLocation)\main.exe"
    Launch $rule $rule -Scope $scope -What 'starts package version 1 by its registered ID'
    Launch $rule -Refused 'permit' -What 'starts nothing without a permit'
    Update-Package (New-Package $name $publisher 2 tlupdate)
    $new = Get-AppxPackage $name
    Check ($new.InstallLocation -ne $package.InstallLocation) 'the update moved the package'
    $package = $new
    Expect $alias blocked 'first connection of package version 2'
    Launch $rule "$($package.InstallLocation)\main.exe" -Scope $scope -What 'the rule of version 1 starts version 2'
    Launch $rule -Refused scope -Scope '-' -What 'a rule for the old file only'
    # The update finishes after every check and before the start.
    $next = New-Package $name $publisher 3 tlupdate
    $exact = "$($package.InstallLocation)\main.exe"
    Launch $exact -Refused scope -Scope '-' -Update $next -What 'a rule for the current file only, with an update coming'
    Check ((Get-AppxPackage $name).PackageFullName -eq $package.PackageFullName) 'nothing was done for that rule'
    $later = $exact -replace '_2\.0\.0\.0_', '_3.0.0.0_'
    Launch $rule $later -Scope $scope -Update $next -What 'the rule for all versions, updated right before the start'
    $package = Get-AppxPackage $name
    Check ("$($package.InstallLocation)\main.exe" -eq $later -and $later -ne $exact) 'version 3 was installed meanwhile'
    Expect $alias blocked 'version 3, which came after the checks,'
    Add-AppxPackage (New-Package "${name}2" $publisher 1 tlsimilar)
    Expect "$apps\tlsimilar.exe" open 'package whose name only starts the same'
    # The user can have one package per name and publisher, so this one coexists.
    Add-AppxPackage (New-Package $name 'CN=Another publisher' 1 tlother)
    Expect "$apps\tlother.exe" blocked 'same package name of another publisher (known scope)'
    # Its publisher makes it another application, although one rule covers both.
    Launch $rule "$($package.InstallLocation)\main.exe" -Scope $scope -What 'the same package name of another publisher changes nothing'
    Restart-Service TunnelLatch
    Expect $alias blocked 'package after a service restart'
    Write-Host (Ctl status)

    Write-Host 'Entries in the Start menu'
    function Update-Entries([int] $version, [hashtable[]] $entries) {
        Update-Package (New-Package $name $publisher $version tlupdate $entries)
        $script:package = Get-AppxPackage $name | Where-Object Publisher -eq $publisher
        $script:main = "$($package.InstallLocation)\main.exe"
        $script:tool = "$($package.InstallLocation)\child\tlprobe.exe"
    }
    $title = 'TunnelLatch update test'
    Update-Entries 4 @{ Id = 'App' }, @{ Id = 'Twin'; Logo = 'Blue.png' }
    Launch $rule $main -Scope $scope -Offers "App=$title=red", "Twin=$title=blue" -Pick Twin -What 'two entries that only differ in their ID'
    Icon $rule none -What 'two entries of one program with different pictures'
    $entries = @{ Id = 'App'; Title = 'Update viewer' },
        @{ Id = 'Tool'; Title = 'Update tool'; Exe = 'child\tlprobe.exe'; Logo = 'Blue.png' },
        @{ Id = 'Inner'; Title = 'Update helper'; Hidden = $true }
    $offers = 'App=Update viewer=red', 'Tool=Update tool=blue'
    Update-Entries 5 $entries
    Launch $rule $main -Scope $scope -Offers $offers -Pick App -What 'the first of two entries, a hidden one is not offered'
    Launch $rule $tool -Scope $scope -Offers $offers -Pick Tool -What 'the second of two entries'
    # The rule still has the path of version 1, which is gone.
    $oldTool = "$(Split-Path $rule)\child\tlprobe.exe"
    Check (!(Test-Path -LiteralPath (Split-Path $rule))) 'nothing is left of version 1'
    Icon $rule red -What 'a program after the update of its package'
    Icon $oldTool blue -What 'another program of it, which has its own'
    $folder = Split-Path $rule
    Icon "$folder\moved\tlprobe.exe" blue -What 'a program that the update has moved'
    Icon "$folder\other\tlprobe.exe" none -What 'another file with the name of an entry'
    Icon "$folder\helper.exe" none -What 'a helper of one of several entries'
    # The interface belongs to another user than the desktop. What Explorer has
    # for somebody else cannot be read, but the files of the package can.
    $other = New-Administrator
    Icon $rule red -As $other -What 'by another administrator'
    Icon $oldTool blue -As $other -What 'another program of it, by another administrator'
    Launch $rule $tool -Scope $scope -Offers ($offers -replace '=\w+$', '=none') -Pick Tool -As $other -What 'the second of two entries, by another administrator'
    $next = New-Package $name $publisher 6 tlupdate $entries
    Launch $rule ($tool -replace '_5\.0\.0\.0_', '_6.0.0.0_') -Scope $scope -Offers $offers -Pick Tool -Update $next -What 'an entry that is updated after it was chosen'
    Expect $alias blocked 'version 6, which came after the choice,'
    Update-Entries 7 @{ Id = 'App'; Hidden = $true }, @{ Id = 'Tool'; Title = 'Update tool'; Exe = 'child\tlprobe.exe'; Logo = 'Transparent.png' }
    Launch $rule $tool -Scope $scope -Pick Tool -What 'the only entry, not the hidden one of the registered program'
    Launch $rule $tool -Scope $scope -Pick Tool -As $other -What 'the only entry, by another administrator'
    Icon $tool none -What 'an entry with an empty picture'
    Icon $tool none -As $other -What 'an entry with an empty picture, by another administrator'
    Update-Entries 8 @{ Id = 'App'; Hidden = $true }
    Launch $rule $main -Refused 'hidden' -Scope $scope -What 'nothing but a hidden entry'
    Update-Entries 9 @{ Id = 'App' }
    Launch $rule $main -Scope $scope -Pick App -What 'version 9 has one entry again'
    Icon "$folder\helper.exe" red -What 'a helper of the only entry'

    Write-Host 'Removing the protection'
    $null = Ctl disable
    Expect $alias open 'package'
    Expect "$app\app-2.0\Editor.exe" open 'EXE'
    Remove-AppxPackage $package.PackageFullName
    Launch $rule -Refused 'missing' -Scope $scope -What 'removed package'
} finally {
    if ($downloads) { [TLFolders]::Set($downloads) }
    foreach ($p in @($old, $imitation) + @($cases | ForEach-Object { $_.Old; $_.Twin })) { if ($p -and !$p.HasExited) { Stop-Process -Id $p.Id -Force } }
    if (Get-Service TunnelLatch -ErrorAction SilentlyContinue) {
        Stop-Service TunnelLatch -ErrorAction Continue
        & "$home_\tlrecover.exe" cleanup --confirm
        & "$env:SystemRoot\System32\sc.exe" delete TunnelLatch | Out-Null
    }
    $listener.Stop()
    Remove-TestPackages
    Remove-Administrator
    Remove-Item -Recurse -Force -LiteralPath $work
    Remove-Item -Recurse -Force -LiteralPath $home_
}
if ($script:failed) { throw "$script:failed checks failed." }
Write-Host 'All checks passed.'
