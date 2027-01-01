#Requires -Version 5.1
<#
Checks the documentation without a build: UTF-8, links to files and headings of
this repository, and the scripts that the text names. Needs Git, runs anywhere.
#>
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$utf8 = New-Object Text.UTF8Encoding $false, $true
$here = '^https://github\.com/hujiaxing09/TunnelLatch/blob/main/'
$problems = New-Object Collections.Generic.List[string]

# As GitHub names the headings of a page.
function Get-Anchor([string] $text) {
    $text = $text -replace '\[([^\]]*)\]\([^)]*\)', '$1'
    ($text.Trim().ToLowerInvariant() -replace '[^\p{L}\p{M}\p{N}\p{Pc} -]', '') -replace ' ', '-'
}
function Get-Anchors([string] $path) {
    $seen = @{}
    foreach ($m in [regex]::Matches($pages[$path], '(?m)^#{1,6} +(.+?)\s*$')) {
        $name = Get-Anchor $m.Groups[1].Value
        if ($seen.ContainsKey($name)) { $seen[$name]++; "$name-$($seen[$name])" } else { $seen[$name] = 0; $name }
    }
}

$files = @(git -C $root ls-files -- '*.md')
if ($LASTEXITCODE -or !$files) { throw 'No documentation found.' }
$pages = @{}
foreach ($file in $files) {
    $path = [IO.Path]::GetFullPath((Join-Path $root $file))
    try { $text = [IO.File]::ReadAllText($path, $utf8) } catch { $problems.Add("${file}: not valid UTF-8"); continue }
    # Without the examples, which can contain anything.
    $pages[$path] = $text -replace '(?ms)^```.*?^```', ''
}
$links = 0
foreach ($file in $files) {
    $path = [IO.Path]::GetFullPath((Join-Path $root $file))
    $text = $pages[$path]
    if ($null -eq $text) { continue }
    if ($text.Contains([char] 0xFFFD)) { $problems.Add("${file}: contains a replacement character") }
    foreach ($m in [regex]::Matches($text, '\]\(([^)\s]+)\)')) {
        $link = $m.Groups[1].Value
        $base = Split-Path -Parent $path
        if ($link -match $here) { $link = $link -replace $here, ''; $base = $root }
        if ($link -match '^[a-z]+:') { continue }
        $links++
        $target, $anchor = $link -split '#', 2
        $page = if ($target) { [IO.Path]::GetFullPath((Join-Path $base ([uri]::UnescapeDataString($target)))) } else { $path }
        if (!(Test-Path -LiteralPath $page)) { $problems.Add("${file}: $link does not exist"); continue }
        if ($anchor -and $pages.ContainsKey($page) -and (Get-Anchors $page) -cnotcontains [uri]::UnescapeDataString($anchor)) { $problems.Add("${file}: no heading for $link") }
    }
    foreach ($m in [regex]::Matches($text, '(?<![\w\\])(?:scripts|lab)\\[\w.-]+\.(?:ps1|py|nsi|cmd)')) {
        if (!(Test-Path -LiteralPath (Join-Path $root $m.Value.Replace('\', '/')))) { $problems.Add("${file}: $($m.Value) does not exist") }
    }
}
if ($problems) { $problems | ForEach-Object { Write-Host $_ }; throw "$($problems.Count) problems in the documentation." }
"$($files.Count) pages and $links links checked."
