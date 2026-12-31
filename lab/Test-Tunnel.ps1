#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
Checks with a real TUN adapter that a program gets its permit only after every
old instance has exited, and never uses another adapter meanwhile. Also starts
programs and an MSIX package with the code of the launch button. Downloads
Wintun, creates the adapter, a service, WFP rules, a trusted test certificate
and the package, and removes them again.
Needs Python 3.11 and a target that also answers without the tunnel. Disposable
machines only.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $Binaries,
    [Parameter(Mandatory)] [switch] $Disposable,
    [string] $Address = '1.1.1.1',
    [int] $Port = 443
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3
if (!$Disposable) { throw 'Only for a disposable machine.' }
if (Get-Service TunnelLatch -ErrorAction SilentlyContinue) { throw 'TunnelLatch is already installed.' }
$bin = (Resolve-Path -LiteralPath $Binaries).Path
$home_ = "$env:ProgramFiles\TunnelLatchTunnelTest"
$work = "$env:SystemDrive\TLTunnelTest"
foreach ($dir in $home_, $work) { if (Test-Path -LiteralPath $dir) { throw "$dir exists." } }
New-Item -ItemType Directory -Path $home_, $work | Out-Null
foreach ($exe in 'tlservice.exe', 'tlctl.exe', 'tlrecover.exe') { Copy-Item "$bin\$exe" $home_ }
$probe = "$bin\tlprobe.exe"
$guid = '6d1f1b0e-3f0c-4d0a-9a55-7c1f6f1f2d11'
$target = "${Address}:$Port"
$tunnel = $null
$cases = @()
$script:failed = 0
$script:tries = 0
$script:ways = @()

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
function Start-Tunnel {
    $info = New-Object Diagnostics.ProcessStartInfo (Get-Command python).Source, "-I `"$PSScriptRoot\tun.py`" `"$work\wintun`" $guid"
    $info.UseShellExecute = $false
    $info.RedirectStandardOutput = $true
    $script:tunnel = [Diagnostics.Process]::Start($info)
    if ($tunnel.StandardOutput.ReadLine() -ne 'ready') { throw 'The adapter could not be created.' }
    New-NetIPAddress -InterfaceAlias TLTun -IPAddress 10.99.0.2 -PrefixLength 24 -PolicyStore ActiveStore | Out-Null
    $time = [Diagnostics.Stopwatch]::StartNew()
    while ((Get-NetIPAddress -InterfaceAlias TLTun -IPAddress 10.99.0.2 -PolicyStore ActiveStore).AddressState -ne 'Preferred') {
        if ($time.Elapsed.TotalSeconds -gt 20) { throw 'The address of the adapter is not ready.' }
        Start-Sleep -Milliseconds 200
    }
    Add-Route
}
function Add-Route { New-NetRoute -DestinationPrefix "$Address/32" -InterfaceAlias TLTun -RouteMetric 0 -PolicyStore ActiveStore | Out-Null }
function Get-Way([string] $text) {
    if ($text -match '(os error|code:) 10013') { return 'blocked' }
    if ($text -match 'os error|code: |TimedOut|timed out') { return 'failed' }
    if ($text -match '10\.99\.0\.2') { return 'tunnel' }
    if ($text -match ('TCP connected from|\d:\d+\s+\S+\s+' + [regex]::Escape($target))) { return 'direct' }
    "unclear $text"
}
# How a new process of this program gets to the target.
function Get-Path([string] $exe, [string] $transport = 'tcp') {
    $p = New-Object Diagnostics.Process
    $p.StartInfo = New-Object Diagnostics.ProcessStartInfo $exe, "--tree-probe leaf $transport $target"
    $p.StartInfo.UseShellExecute = $false
    $p.StartInfo.RedirectStandardOutput = $true
    $p.StartInfo.RedirectStandardError = $true
    $null = $p.Start()
    $text = $p.StandardError.ReadToEnd() + $p.StandardOutput.ReadToEnd()
    $p.WaitForExit()
    $script:tries++
    if ($transport -eq 'udp' -and $p.ExitCode -eq 0) { return 'sent' }
    Get-Way $text
}
# The same for a process that is running already.
function Get-OldPath($process) {
    $process.StandardInput.WriteLine($target)
    $script:tries++
    do {
        $read = $process.StandardOutput.ReadLineAsync()
        if (!$read.Wait(20000)) { throw "No answer from PID $($process.Id)" }
        $line = $read.Result
    } until ($null -eq $line -or $line -match ('os error|timed out|\d:\d+\s+\S+\s+' + [regex]::Escape($target)))
    Get-Way $line
}
function Start-Idle([string] $exe) {
    $info = New-Object Diagnostics.ProcessStartInfo $exe
    $info.UseShellExecute = $false
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = $true
    $info.StandardOutputEncoding = [Text.Encoding]::UTF8
    $process = [Diagnostics.Process]::Start($info)
    # Windows PowerShell can put a byte order mark before the first line.
    $process.StandardInput.WriteLine()
    $process
}
# Packets to the target that leave through the other adapters. Windows reports a
# datagram as sent even if it is dropped, so only a capture tells.
function Get-Packets([scriptblock] $action) {
    $file = "$work\$([guid]::NewGuid())"
    pktmon filter remove | Out-Null
    pktmon filter add TLTarget -i $Address | Out-Null
    pktmon start --capture --comp nics --pkt-size 128 --file-name "$file.etl" | Out-Null
    if ($LASTEXITCODE) { throw 'The capture did not start.' }
    try { & $action | Out-Null; Start-Sleep -Milliseconds 500 } finally { pktmon stop | Out-Null }
    pktmon etl2txt "$file.etl" --out "$file.txt" | Out-Null
    if ($LASTEXITCODE) { throw 'The capture cannot be read.' }
    @(Select-String -LiteralPath "$file.txt" -Pattern "> $([regex]::Escape($Address))\.\d+:").Count
}
function Expect([string] $exe, [string] $way, [string] $what) {
    $found = Get-Path $exe
    Check ($found -eq $way) "$what  $way$(if ($found -ne $way) { ", found $found" })"
}
# The service needs a moment. Until then there must be no other way out.
function Wait-Tunnel([string[]] $programs, [string] $what) {
    $time = [Diagnostics.Stopwatch]::StartNew()
    $seen = @()
    foreach ($exe in $programs) {
        do {
            $found = Get-Path $exe
            $seen += $found
            if ($found -ne 'tunnel') { Start-Sleep -Milliseconds 500 }
        } until ($found -eq 'tunnel' -or $time.Elapsed.TotalSeconds -gt 45)
    }
    $other = @($seen | Where-Object { $_ -notin 'tunnel', 'blocked', 'failed' })
    Check ($found -eq 'tunnel' -and !$other) "$what  $([int] $time.Elapsed.TotalSeconds) s, $($seen.Count) tries$(if ($other) { ", $other" })"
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
    Check ((Get-ShortPath "$folder\Long Program Zeta.exe") -eq $case.Alias) "$($case.Name)  the 8.3 path belongs to another program"
}

try {
    Write-Host 'Real TUN adapter'
    [Net.ServicePointManager]::SecurityProtocol = 'Tls12'
    Invoke-WebRequest https://www.wintun.net/builds/wintun-0.14.1.zip -OutFile "$work\wintun.zip" -UseBasicParsing
    $hash = (Get-FileHash "$work\wintun.zip" -Algorithm SHA256).Hash
    if ($hash -ne '07C256185D6EE3652E09FA55C0B673E2624B565E02C4B9091C79CA7D2F24EF51') { throw "Unexpected Wintun $hash" }
    Expand-Archive "$work\wintun.zip" $work
    Start-Tunnel
    $free = "$work\Free\free.exe"
    $plain = "$work\Plain\plain.exe"
    Place $free
    Place $plain
    Expect $free tunnel 'without protection'
    & "$home_\tlctl.exe" interfaces

    Write-Host 'Rules in BFE with a permit for this adapter'
    & "$home_\tlctl.exe" check-clean
    if ($LASTEXITCODE) { throw 'Existing TunnelLatch rules.' }
    $env:TL_TEST_TUN_GUID = $guid
    cargo test --locked --lib wfp::tests::isolated_bfe_lifecycle -- --ignored --exact --nocapture | Out-Host
    Check ($LASTEXITCODE -eq 0) 'isolated_bfe_lifecycle'

    Write-Host 'Old instances started by an 8.3 path'
    [IO.File]::WriteAllText("$home_\policy.toml", "version = 1`nenabled = false`napps = []`n")
    New-Service -Name TunnelLatch -BinaryPathName "`"$home_\tlservice.exe`"" -DependsOn BFE -StartupType Manual | Out-Null
    Start-Service TunnelLatch
    $null = Ctl select $guid
    $null = Ctl add $plain
    $app = "$work\Editor"
    Place "$app\Editor.exe"
    $null = Ctl cover "$app\*" "$app\Editor.exe"
    Place "$work\Old\Long Program Zeta.exe"
    $cases = foreach ($case in @(
            @{ Name = 'one program, moved before'; Folder = "$work\Single\Long Folder Name"; Before = $true }
            @{ Name = 'one program, moved after'; Folder = "$work\Second\Long Folder Name"; Before = $false }
            @{ Name = 'folder, moved before'; Folder = "$app\First\Long Folder Name"; Before = $true }
            @{ Name = 'folder, moved after'; Folder = "$app\Long Folder Name"; Before = $false })) {
        $backup = "$work\Backup\$($case.Name)"
        New-Item -ItemType Directory $backup | Out-Null
        $main = "$($case.Folder)\Long Program Name.exe"
        Place $main
        $alias = Get-ShortPath $main
        if (!$alias.Contains('~')) { throw "This test needs 8.3 names on $env:SystemDrive" }
        if (!$main.StartsWith($app)) { $null = Ctl add $main }
        Start-Sleep -Milliseconds 100
        $old = Start-Idle $alias
        Check ((Get-OldPath $old) -eq 'tunnel') "$($case.Name)  old instance is online before the rule"
        [pscustomobject] @{ Name = $case.Name; Folder = $case.Folder; Main = $main; Alias = $alias; Backup = $backup; Before = $case.Before; Old = $old }
    }
    foreach ($case in $cases) { if ($case.Before) { Move-Alias $case } }
    $null = Ctl enable
    Wait-Tunnel $plain 'a program without old instances is let through'
    foreach ($case in $cases) { if (!$case.Before) { Move-Alias $case } }
    foreach ($step in 'running', 'restarted') {
        $ways = @{}
        foreach ($i in 1..8) {
            foreach ($case in $cases) {
                $ways[$case.Name] += , (Get-Path $case.Main) + , (Get-OldPath $case.Old)
            }
            Start-Sleep 2
        }
        foreach ($case in $cases) {
            $other = @($ways[$case.Name] | Where-Object { $_ -ne 'blocked' })
            Check (!$other) "$($case.Name)  new version and old instance blocked, service $step$(if ($other) { ", $($other.Count) of 16 $($other[0])" })"
        }
        Expect $plain tunnel 'others keep their permit'
        if ($step -eq 'running') { Restart-Service TunnelLatch; Wait-Tunnel $plain 'permit after a service restart' }
    }
    foreach ($case in $cases) { $case.Old.Kill(); $case.Old.WaitForExit() }
    Wait-Tunnel $cases.Main 'permit once the old instances have exited'

    Write-Host 'Launch button'
    Launch $plain $plain -What 'an ordinary program'
    $versions = "$work\Versions"
    Place "$versions\app-1.0\Tool.exe"
    $null = Ctl cover "$versions\*" "$versions\app-1.0\Tool.exe"
    Place "$versions\app-2.0\Tool.exe"
    Remove-Item -Recurse "$versions\app-1.0"
    Launch "$versions\app-1.0\Tool.exe" "$versions\app-2.0\Tool.exe" -What 'an ordinary program after an update'
    $name = 'TunnelLatch.UpdateTest'
    $publisher = 'CN=TunnelLatch update test'
    $alias = "$env:LOCALAPPDATA\Microsoft\WindowsApps\tlupdate.exe"
    Add-AppxPackage (New-Package $name $publisher 1 tlupdate)
    $rule = "$((Get-AppxPackage $name).InstallLocation)\main.exe"
    $old = Start-Idle $alias
    $null = Ctl cover "$(Split-Path (Split-Path $rule))\${name}_*" $rule
    Launch $rule -Refused waiting -What 'a package with an old instance'
    $old.Kill()
    $old.WaitForExit()
    Wait-Tunnel $alias 'package version 1 gets its permit'
    Launch $rule $rule -What 'package version 1'
    Add-AppxPackage (New-Package $name $publisher 2 tlupdate)
    $new = "$((Get-AppxPackage $name).InstallLocation)\main.exe"
    Check ($new -ne $rule) 'the update moved the package'
    Launch $rule $new -What 'package version 2 by the rule of version 1'
    Expect $alias tunnel 'package version 2'
    $env:TL_TEST_SERVICES = '1'
    cargo test --locked -p tunnellatch-gui -- --ignored --exact --nocapture tasks::tests::isolated_own_service_cannot_be_stopped | Out-Host
    Check ($LASTEXITCODE -eq 0) 'the interface refuses to stop its own service'

    Write-Host 'Without the tunnel'
    foreach ($i in 1..3) {
        $tunnel.Kill()
        $tunnel.WaitForExit()
        $programs = $plain, $cases[0].Main, $cases[2].Main
        $script:ways = @()
        $count = Get-Packets {
            foreach ($n in 1..6) { foreach ($exe in $programs) { $script:ways += Get-Path $exe; $null = Get-Path $exe udp } }
        }
        $other = @($ways | Where-Object { $_ -ne 'blocked' })
        Check (!$other) "adapter gone, $($ways.Count) TCP connections blocked$(if ($other) { ", $other" })"
        Check ($count -eq 0) "no packet of them or of $($ways.Count) UDP datagrams left  $count"
        $tcp = Get-Packets { $script:ways = Get-Path $free }
        $udp = Get-Packets { Get-Path $free udp }
        Check ($ways -eq 'direct' -and $tcp -gt 0 -and $udp -gt 0) "an unprotected program shows the other way out  $ways, $tcp TCP and $udp UDP packets"
        Start-Tunnel
        Wait-Tunnel $plain, $cases[0].Main, $cases[2].Main 'permit after a reconnect'
    }
    Remove-NetRoute -DestinationPrefix "$Address/32" -InterfaceAlias TLTun -Confirm:$false
    Expect $free direct 'route removed, an unprotected program'
    Expect $plain blocked 'route removed, protected'
    Add-Route
    Wait-Tunnel $plain 'permit with the route'
    Stop-Service TunnelLatch
    Expect $plain blocked 'service stopped'
    Start-Service TunnelLatch
    Wait-Tunnel $plain 'permit after the start of the service'
    Write-Host "$tries connections in total"
} finally {
    pktmon stop | Out-Null
    pktmon filter remove | Out-Null
    foreach ($case in $cases) { if (!$case.Old.HasExited) { $case.Old.Kill() } }
    if (Get-Service TunnelLatch -ErrorAction SilentlyContinue) {
        Stop-Service TunnelLatch -ErrorAction Continue
        & "$home_\tlrecover.exe" cleanup --confirm
        & "$env:SystemRoot\System32\sc.exe" delete TunnelLatch | Out-Null
    }
    if ($tunnel -and !$tunnel.HasExited) { $tunnel.Kill(); $tunnel.WaitForExit() }
    Remove-TestPackages
    Start-Sleep 1
    Remove-Item -Recurse -Force -LiteralPath $home_, $work -ErrorAction Continue
}
if ($failed) { throw "$failed checks failed." }
Write-Host 'All checks passed.'
