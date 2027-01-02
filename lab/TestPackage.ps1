#Requires -Version 5.1
<#
Functions for the lab scripts that need an MSIX package. Load them with a dot.
They use $probe, $work and Check of the script. The packages contain only the
probe and are signed with a new certificate that this computer then trusts.
#>
$certs = @()

# Every entry has an Id, and can have an Exe, a Title, a Logo and be Hidden. The
# first one belongs to the alias.
function New-Package([string] $name, [string] $publisher, [int] $version, [string] $alias, [hashtable[]] $Entries = @(@{ Id = 'App' })) {
    $kit = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\10.*\x64\makeappx.exe" -ErrorAction SilentlyContinue |
        Sort-Object FullName | Select-Object -Last 1 | ForEach-Object DirectoryName
    if (!$kit) { throw 'The Windows SDK is required for the MSIX part.' }
    # A package has to name the architecture of its programs.
    $pe = [IO.File]::ReadAllBytes($probe)
    $arch = switch ([BitConverter]::ToUInt16($pe, [BitConverter]::ToInt32($pe, 60) + 4)) {
        0x8664 { 'x64' }
        0xAA64 { 'arm64' }
        default { throw "Unexpected architecture $_" }
    }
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
    # Not in the manifest, and without an icon.
    Place "$source\other\tlprobe.exe"
    Place "$source\helper.exe"
    Add-Type -AssemblyName System.Drawing
    foreach ($color in 'Red', 'Blue', 'Transparent') {
        $picture = New-Object Drawing.Bitmap 150, 150
        $graphics = [Drawing.Graphics]::FromImage($picture)
        $graphics.FillEllipse((New-Object Drawing.SolidBrush ([Drawing.Color]::$color)), 15, 15, 120, 120)
        $graphics.Dispose()
        $picture.Save("$source\$color.png")
        $picture.Dispose()
    }
    $apps = foreach ($entry in $Entries) {
        $exe = if ($entry['Exe']) { $entry['Exe'] } else { 'main.exe' }
        $title = if ($entry['Title']) { $entry['Title'] } else { 'TunnelLatch update test' }
        $logo = if ($entry['Logo']) { $entry['Logo'] } else { 'Red.png' }
        $hidden = if ($entry['Hidden']) { 'AppListEntry="none"' }
        $extension = if ($entry -eq $Entries[0]) {
            "<Extensions><uap3:Extension Category=`"windows.appExecutionAlias`" Executable=`"$exe`" EntryPoint=`"Windows.FullTrustApplication`"><uap3:AppExecutionAlias><desktop:ExecutionAlias Alias=`"$alias.exe`"/></uap3:AppExecutionAlias></uap3:Extension></Extensions>"
        }
        "<Application Id=`"$($entry['Id'])`" Executable=`"$exe`" EntryPoint=`"Windows.FullTrustApplication`"><uap:VisualElements DisplayName=`"$title`" Description=`"Test`" BackgroundColor=`"transparent`" Square150x150Logo=`"$logo`" Square44x44Logo=`"$logo`" $hidden/>$extension</Application>"
    }
    [IO.File]::WriteAllText("$source\AppxManifest.xml", @"
<?xml version="1.0" encoding="utf-8"?>
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10" xmlns:uap="http://schemas.microsoft.com/appx/manifest/uap/windows10" xmlns:uap3="http://schemas.microsoft.com/appx/manifest/uap/windows10/3" xmlns:desktop="http://schemas.microsoft.com/appx/manifest/desktop/windows10" xmlns:rescap="http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities" IgnorableNamespaces="uap uap3 desktop rescap">
  <Identity Name="$name" Publisher="$publisher" Version="$version.0.0.0" ProcessorArchitecture="$arch"/>
  <Properties><DisplayName>TunnelLatch update test</DisplayName><PublisherDisplayName>TunnelLatch</PublisherDisplayName><Logo>Red.png</Logo></Properties>
  <Dependencies><TargetDeviceFamily Name="Windows.Desktop" MinVersion="10.0.17763.0" MaxVersionTested="10.0.26100.0"/></Dependencies>
  <Resources><Resource Language="en-us"/></Resources>
  <Applications>$apps</Applications>
  <Capabilities><rescap:Capability Name="runFullTrust"/></Capabilities>
</Package>
"@)
    $log = & "$kit\makeappx.exe" pack /o /d $source /p "$source.msix"
    if ($LASTEXITCODE) { throw "makeappx failed: $log" }
    $log = & "$kit\signtool.exe" sign /fd SHA256 /sm /s My /sha1 $cert.Thumbprint "$source.msix"
    if ($LASTEXITCODE) { throw "signtool failed: $log" }
    "$source.msix"
}

# Windows can take a moment to let go of a program that has just ended, and
# refuses the update meanwhile.
function Update-Package([string] $file) { Add-AppxPackage -ForceApplicationShutdown $file }

function Remove-TestPackages {
    Get-AppxPackage 'TunnelLatch.UpdateTest*' | Remove-AppxPackage
    foreach ($cert in $certs) {
        foreach ($store in 'My', 'TrustedPeople') { Remove-Item "Cert:\LocalMachine\$store\$($cert.Thumbprint)" }
    }
}

# Programs start through the desktop of the user. A hosted Windows 11 still shows
# the setup pages of the first sign-in, and has no desktop as long as they are open.
function Wait-Desktop {
    $windows = [Activator]::CreateInstance([type]::GetTypeFromCLSID('9BA05972-F6A8-11CF-A442-00A0C90A8F39'))
    $time = [Diagnostics.Stopwatch]::StartNew()
    while ($null -eq $windows.FindWindowSW(0, $null, 8, [ref] 0, 1)) {
        if ($time.Elapsed.TotalSeconds -gt 60) { throw 'There is no desktop.' }
        Get-Process WWAHost -ErrorAction SilentlyContinue | Stop-Process -Force
        Start-Sleep 1
    }
}

# An administrator who is not the user at the desktop, as one who confirms the
# elevation with an account of their own. Windows asks nothing meanwhile.
$uac = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$consent = $null
function New-Administrator {
    $password = ConvertTo-SecureString "Tl-$([guid]::NewGuid())" -AsPlainText -Force
    New-LocalUser TLTestAdmin -Password $password | Out-Null
    Add-LocalGroupMember -SID S-1-5-32-544 -Member TLTestAdmin
    $script:consent = (Get-ItemProperty $uac).ConsentPromptBehaviorAdmin
    Set-ItemProperty $uac ConsentPromptBehaviorAdmin 0
    New-Object pscredential "$env:COMPUTERNAME\TLTestAdmin", $password
}
function Remove-Administrator {
    if ($null -ne $consent) { Set-ItemProperty $uac ConsentPromptBehaviorAdmin $consent }
    Get-LocalUser TLTestAdmin -ErrorAction SilentlyContinue | Remove-LocalUser
}

# Runs the test with the elevated rights of that account.
function Invoke-AsAdministrator([pscredential] $account, [string] $test) {
    $exe = cargo test --locked -p tunnellatch-gui --no-run --message-format json | ForEach-Object {
        $line = $_ | ConvertFrom-Json
        if ($line.reason -eq 'compiler-artifact' -and $line.executable) { $line.executable }
    } | Select-Object -Last 1
    Copy-Item $exe "$work\gui-test.exe" -Force
    Remove-Item "$work\other.*"
    $lines = @('@echo off')
    $lines += Get-ChildItem Env:TL_TEST_* | ForEach-Object { "set `"$($_.Name)=$($_.Value)`"" }
    $lines += "`"$work\gui-test.exe`" --ignored --exact --nocapture $test > `"$work\other.txt`" 2>&1"
    $lines += "> `"$work\other.end`" echo %errorlevel%"
    Set-Content "$work\other.cmd" $lines -Encoding ASCII
    $elevate = "Start-Process cmd.exe -Verb RunAs -WindowStyle Hidden -ArgumentList '/c $work\other.cmd'"
    Start-Process powershell.exe "-NoProfile -Command `"$elevate`"" -Credential $account -WorkingDirectory $work
    foreach ($i in 1..180) { if (Test-Path "$work\other.end") { break }; Start-Sleep -Milliseconds 500 }
    Start-Sleep -Milliseconds 200
    if (Test-Path "$work\other.txt") { Get-Content "$work\other.txt" -Encoding UTF8 | Out-Host }
    (Test-Path "$work\other.end") -and (Get-Content "$work\other.end").Trim() -eq '0'
}

function Invoke-Test([string] $test, [pscredential] $As) {
    if ($As) { return Invoke-AsAdministrator $As $test }
    cargo test --locked -p tunnellatch-gui -- --ignored --exact --nocapture $test | Out-Host
    $LASTEXITCODE -eq 0
}

# Uses the code of the launch button and ends the new process again. It asks
# the installed service, unless a scope is given ('-' for the exact path).
# $Update is a package that gets installed between the last check and the start.
# $Offers are the entries that the user has to choose from, and $Pick is the ID
# of the one that has to run in the end.
function Launch([string] $path, [string] $starts, [string] $Refused, [string] $Scope, [string] $Update, [string[]] $Offers, [string] $Pick, [pscredential] $As, [string] $What) {
    $env:TL_TEST_LAUNCH = $path
    $env:TL_TEST_STARTS = $starts
    $env:TL_TEST_REFUSED = $Refused
    $env:TL_TEST_SCOPE = $Scope
    $env:TL_TEST_UPDATE = $Update
    $env:TL_TEST_OFFERS = $Offers -join '|'
    $env:TL_TEST_PICK = $Pick
    Wait-Desktop
    Check (Invoke-Test 'control::tests::isolated_launch_like_the_button' $As) "launch: $What"
}

# The color that the list shows for a program of a package.
function Icon([string] $path, [string] $color, [pscredential] $As, [string] $What) {
    $env:TL_TEST_ICON = $path
    $env:TL_TEST_COLOR = $color
    Check (Invoke-Test 'control::tests::isolated_icon_of_a_package' $As) "icon: $What"
}
