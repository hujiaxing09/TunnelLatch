#Requires -Version 5.1
[CmdletBinding()]
param(
    [ValidatePattern('^[a-zA-Z0-9_.-]+\.zip$')]
    [string] $ArchiveName = 'TunnelLatch-win-x64.zip',
    [switch] $ZipOnly,
    [switch] $SkipAdapterProbe,
    # For a release: fail at once if the integration tests cannot run.
    [switch] $RequireIntegrationTests
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$target = 'x86_64-pc-windows-msvc'
# The unit tests pass for any user. The integration tests read the settings of
# other users and open every process, as the service does as SYSTEM.
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$admin = ([Security.Principal.WindowsPrincipal] $identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$command = 'cargo test --locked --lib -- --ignored --nocapture elevated_'
$missing = "Integration tests NOT RUN, they need administrator rights. Run this as administrator before publishing: $command"
if (!$admin) {
    if ($RequireIntegrationTests) { throw $missing }
    Write-Warning $missing
}
Push-Location -LiteralPath $root
try {
    if (!$ZipOnly) {
        $nsis = @("$root\target\nsis\makensis.exe", "${env:ProgramFiles(x86)}\NSIS\makensis.exe") |
            Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
        if (!$nsis) { $nsis = (Get-Command makensis.exe -ErrorAction SilentlyContinue).Source }
        if (!$nsis) { throw 'NSIS 3 is required to build Setup.exe. Use -ZipOnly to skip the installer.' }
    }
    & "$PSScriptRoot\Test-InstallPlan.ps1"
    cargo fmt --all -- --check
    if ($LASTEXITCODE) { throw 'Formatting failed.' }
    cargo clippy --locked --workspace --all-targets -- -D warnings
    if ($LASTEXITCODE) { throw 'Clippy failed.' }
    if ($SkipAdapterProbe) {
        cargo test --locked --workspace -- --skip ip_helper_smoke
    } else {
        cargo test --locked --workspace
    }
    if ($LASTEXITCODE) { throw 'Unit tests failed.' }
    if ($admin) {
        cargo test --locked --lib -- --ignored --nocapture elevated_
        if ($LASTEXITCODE) { throw 'Integration tests failed.' }
        cargo test --locked -p tunnellatch-gui -- --ignored --nocapture elevated_
        if ($LASTEXITCODE) { throw 'Integration tests failed.' }
    }
    cargo build --release --workspace --locked --target $target
    if ($LASTEXITCODE) { throw 'Build failed.' }
    $metadata = cargo metadata --locked --format-version 1 --filter-platform $target
    if ($LASTEXITCODE) { throw 'Cargo metadata failed.' }
    $metadata = $metadata | ConvertFrom-Json
    $release = Join-Path $metadata.target_directory "$target\release"
    $dist = Join-Path $root 'dist'
    $stage = Join-Path $dist ('TunnelLatch-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $stage -Force | Out-Null
    $hashes = [ordered]@{}
    foreach ($file in 'tlctl.exe','tlservice.exe','tlrecover.exe','TunnelLatch.exe','tlprobe.exe') {
        $dest = Join-Path $stage $file
        Copy-Item -LiteralPath (Join-Path $release $file) -Destination $dest
        $hashes[$file] = (Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash
    }
    $hashes | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $stage 'binaries.json') -Encoding ASCII
    foreach ($file in 'scripts\Install.cmd','scripts\Uninstall.cmd','scripts\Install.ps1','scripts\Uninstall.ps1','README.md','ARCHITECTURE.md','PLAN.md','TEST_REPORT.md','Cargo.lock','LICENSE') {
        Copy-Item -LiteralPath $file -Destination $stage
    }
    $lab = New-Item -ItemType Directory -Path (Join-Path $stage 'lab')
    Get-ChildItem -LiteralPath 'lab' -File | Where-Object { $_.Extension -in '.py','.md','.txt','.ps1' } |
        Copy-Item -Destination $lab.FullName
    # The setup program installs this one file, so it starts with our own license.
    $own = $metadata.packages | Where-Object name -eq 'tunnellatch'
    $notices = Join-Path $stage 'THIRD_PARTY.txt'
    Add-Content -LiteralPath $notices -Encoding UTF8 -Value @(
        "=== TunnelLatch $($own.version) [$($own.license)] Copyright 2026 TunnelLatch contributors ==="
        'Source code of every release: https://github.com/hujiaxing09/TunnelLatch/releases'
        ''
    )
    Get-Content -LiteralPath 'LICENSE' -Raw -Encoding UTF8 | Add-Content -LiteralPath $notices -Encoding UTF8
    # All of them can be part of a program under AGPL-3.0.
    $compatible = '0BSD','Apache-2.0','BSD-2-Clause','BSD-3-Clause','BSL-1.0','CC0-1.0','ISC','MIT','Unicode-3.0','Unlicense','Zlib'
    foreach ($package in $metadata.packages) {
        if (-not $package.source) { continue }
        $unknown = $package.license -split ' OR | AND |[/()]' | Where-Object { $_ -and $_ -notin $compatible }
        if ($unknown -or !$package.license) { throw "Check whether the license of $($package.name) fits AGPL-3.0: $($package.license)" }
        Add-Content -LiteralPath $notices -Encoding UTF8 -Value "=== $($package.name) $($package.version) [$($package.license)] ==="
        $licenses = Get-ChildItem -LiteralPath (Split-Path $package.manifest_path) -File |
            Where-Object { $_.Name -match '^(LICENSE|COPYING|NOTICE)' }
        if (-not $licenses) {
            $name = if ($package.repository -like 'https://github.com/emilk/egui*') { 'egui' } else { $package.name }
            $licenses = Get-ChildItem -LiteralPath "$PSScriptRoot\licenses" -File -Filter "$name-$($package.version)-LICENSE*"
            if (-not $licenses) { throw "Check license for $($package.name)" }
        }
        foreach ($license in $licenses) {
            Get-Content -LiteralPath $license.FullName -Raw -Encoding UTF8 | Add-Content -LiteralPath $notices -Encoding UTF8
        }
    }
    $archive = Join-Path $dist $ArchiveName
    Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $archive -Force
    $digest = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash
    "$digest  $ArchiveName" | Set-Content -LiteralPath "$archive.sha256" -Encoding ASCII
    Write-Output "Archive SHA256 $digest"
    Write-Output "Expanded release in $stage"
    if (!$ZipOnly) {
        $setupName = 'TunnelLatch-Setup-x64.exe'
        $setup = Join-Path $dist $setupName
        $flags = @('/V2','/WX','/INPUTCHARSET','UTF8',"/DSTAGE=$stage","/DOUTPUT=$setup","/DVERSION=$($own.version)")
        & $nsis @flags "$PSScriptRoot\TunnelLatch.nsi"
        if ($LASTEXITCODE) { throw 'Installer build failed.' }
        $digest = (Get-FileHash -LiteralPath $setup).Hash
        "$digest  $setupName" | Set-Content -LiteralPath "$setup.sha256" -Encoding ASCII
        Write-Output "Installer $setup SHA256 $digest"
    }
    if ($admin) { Write-Output 'Unit tests and integration tests passed.' } else {
        Write-Output 'Unit tests passed.'
        Write-Warning $missing
    }
} finally {
    Pop-Location
}
