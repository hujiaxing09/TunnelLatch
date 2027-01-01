#Requires -Version 5.1
<#
Functions for the lab scripts that need an MSIX package. Load them with a dot.
They use $probe, $work and Check of the script. The packages contain only the
probe and are signed with a new certificate that this computer then trusts.
#>
$certs = @()

function New-Package([string] $name, [string] $publisher, [int] $version, [string] $alias, [switch] $Twin) {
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
    [IO.File]::WriteAllBytes("$source\logo.png", [Convert]::FromBase64String('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=='))
    $visual = 'DisplayName="TunnelLatch update test" Description="Test" BackgroundColor="transparent" Square150x150Logo="logo.png" Square44x44Logo="logo.png"'
    $second = if ($Twin) { "<Application Id=`"Twin`" Executable=`"main.exe`" EntryPoint=`"Windows.FullTrustApplication`"><uap:VisualElements $visual/></Application>" }
    [IO.File]::WriteAllText("$source\AppxManifest.xml", @"
<?xml version="1.0" encoding="utf-8"?>
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10" xmlns:uap="http://schemas.microsoft.com/appx/manifest/uap/windows10" xmlns:uap3="http://schemas.microsoft.com/appx/manifest/uap/windows10/3" xmlns:desktop="http://schemas.microsoft.com/appx/manifest/desktop/windows10" xmlns:rescap="http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities" IgnorableNamespaces="uap uap3 desktop rescap">
  <Identity Name="$name" Publisher="$publisher" Version="$version.0.0.0" ProcessorArchitecture="$arch"/>
  <Properties><DisplayName>TunnelLatch update test</DisplayName><PublisherDisplayName>TunnelLatch</PublisherDisplayName><Logo>logo.png</Logo></Properties>
  <Dependencies><TargetDeviceFamily Name="Windows.Desktop" MinVersion="10.0.17763.0" MaxVersionTested="10.0.26100.0"/></Dependencies>
  <Resources><Resource Language="en-us"/></Resources>
  <Applications><Application Id="App" Executable="main.exe" EntryPoint="Windows.FullTrustApplication">
    <uap:VisualElements $visual/>
    <Extensions><uap3:Extension Category="windows.appExecutionAlias" Executable="main.exe" EntryPoint="Windows.FullTrustApplication"><uap3:AppExecutionAlias><desktop:ExecutionAlias Alias="$alias.exe"/></uap3:AppExecutionAlias></uap3:Extension></Extensions>
  </Application>$second</Applications>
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

# Uses the code of the launch button and ends the new process again. It asks
# the installed service, unless a scope is given ('-' for the exact path).
# $Update is a package that gets installed between the last check and the start.
function Launch([string] $path, [string] $starts, [string] $Refused, [string] $Scope, [string] $Update, [string] $What) {
    $env:TL_TEST_LAUNCH = $path
    $env:TL_TEST_STARTS = $starts
    $env:TL_TEST_REFUSED = $Refused
    $env:TL_TEST_SCOPE = $Scope
    $env:TL_TEST_UPDATE = $Update
    Wait-Desktop
    cargo test --locked -p tunnellatch-gui -- --ignored --exact --nocapture control::tests::isolated_launch_like_the_button | Out-Host
    Check ($LASTEXITCODE -eq 0) "launch: $What"
}
