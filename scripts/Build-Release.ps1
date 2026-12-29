#Requires -Version 5.1
[CmdletBinding()]
param(
    [ValidatePattern('^[a-zA-Z0-9_.-]+\.zip$')]
    [string] $ArchiveName = 'TunnelLatch-Standard-win-x64.zip',
    [switch] $ZipOnly,
    [switch] $SkipAdapterProbe
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$target = 'x86_64-pc-windows-msvc'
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
    if ($LASTEXITCODE) { throw 'Tests failed.' }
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
    $notices = Join-Path $stage 'THIRD_PARTY.txt'
    Add-Content -LiteralPath $notices -Encoding UTF8 -Value '=== TunnelLatch [Apache-2.0] Copyright 2026 TunnelLatch contributors ==='
    Get-Content -LiteralPath 'LICENSE' -Raw -Encoding UTF8 | Add-Content -LiteralPath $notices -Encoding UTF8
    foreach ($package in $metadata.packages) {
        if (-not $package.source) { continue }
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
        $version = ($metadata.packages | Where-Object name -eq 'tunnellatch').version
        $setupName = 'TunnelLatch-Setup-x64.exe'
        $setup = Join-Path $dist $setupName
        $flags = @('/V2','/WX','/INPUTCHARSET','UTF8',"/DSTAGE=$stage","/DOUTPUT=$setup","/DVERSION=$version")
        & $nsis @flags "$PSScriptRoot\TunnelLatch.nsi"
        if ($LASTEXITCODE) { throw 'Installer build failed.' }
        $digest = (Get-FileHash -LiteralPath $setup).Hash
        "$digest  $setupName" | Set-Content -LiteralPath "$setup.sha256" -Encoding ASCII
        Write-Output "Installer $setup SHA256 $digest"
    }
} finally {
    Pop-Location
}
