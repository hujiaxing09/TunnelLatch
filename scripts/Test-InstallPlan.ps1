#Requires -Version 5.1
# Load only the path and registration checks, never the installer body.
$ErrorActionPreference = 'Stop'
foreach ($name in 'Install.ps1','Uninstall.ps1') {
    $tokens = $errors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile(
        (Join-Path $PSScriptRoot $name), [ref]$tokens, [ref]$errors)
    if ($errors) { throw $errors[0] }
    if ($name -eq 'Install.ps1') {
        foreach ($node in $ast.EndBlock.Statements) {
            if ($node -is [Management.Automation.Language.FunctionDefinitionAst] -and
                $node.Name -in 'Test-OrphanedPoc','Get-InstallFolder','Test-InstallParent',
                    'New-InstallJunction','Remove-InstallJunction') {
                . ([scriptblock]::Create($node.Extent.Text))
            }
        }
    }
}

$folder = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) ('TunnelLatch Test ' + [guid]::NewGuid())
if ((Get-InstallFolder $folder) -ne $folder) { throw 'Valid folder rejected.' }
foreach ($bad in 'C:\','relative','\\host\share','C:\test\..','C:\test\.. \x',$PSScriptRoot) {
    $rejected = $false
    try { $null = Get-InstallFolder $bad } catch { $rejected = $true }
    if (!$rejected) { throw "Unsafe or occupied folder accepted: $bad" }
}
$scratch = Join-Path ([IO.Path]::GetTempPath()) ('TunnelLatch-' + [guid]::NewGuid())
$target = Join-Path $scratch 'Target'
$aliasPath = Join-Path $scratch 'Custom Path'
New-Item -ItemType Directory -Path $target | Out-Null
try {
    New-InstallJunction $aliasPath $target
    $file = Join-Path $target 'marker'
    [IO.File]::WriteAllText($file, 'ok')
    if ([IO.File]::ReadAllText((Join-Path $aliasPath 'marker')) -ne 'ok') { throw 'Invalid junction.' }
    $rejected = $false
    try { $null = Get-InstallFolder $aliasPath } catch { $rejected = $true }
    if (!$rejected) { throw 'Pre-existing junction accepted.' }
    Remove-InstallJunction $aliasPath $folder
    if (![IO.Directory]::Exists($aliasPath)) { throw 'Foreign junction removed.' }
    Remove-InstallJunction $aliasPath $target
    if ([IO.Directory]::Exists($aliasPath) -or ![IO.File]::Exists($file)) { throw 'Junction cleanup failed.' }
    $rejected = $false
    try { New-InstallJunction $target $target } catch { $rejected = $true }
    if (!$rejected -or ![IO.File]::Exists($file)) { throw 'Occupied directory replaced.' }
} finally {
    Remove-InstallJunction $aliasPath $target
    [IO.File]::Delete((Join-Path $target 'marker'))
    [IO.Directory]::Delete($target, $false)
    [IO.Directory]::Delete($scratch, $false)
}

$ui = Join-Path $folder 'TunnelLatch.exe'
$service = @{
    State = 'Stopped'
    DisplayName = 'TunnelLatch (PoC)'
    StartName = 'LocalSystem'
    StartMode = 'Auto'
    ServiceType = 'Own Process'
    PathName = '"' + (Join-Path $folder 'tlservice.exe') + '"'
}
$task = @{ State = 'Disabled'; Actions = @{ Execute = $ui; Arguments = '--tray' } }
if (!(Test-OrphanedPoc $service $task $ui $folder)) { throw 'Orphan not detected.' }
foreach ($field in $service.Keys) {
    $other = $service.Clone()
    $other[$field] = 'other'
    if (Test-OrphanedPoc $other $task $ui $folder) { throw "Unexpected service accepted: $field" }
}
if (Test-OrphanedPoc $service $task 'other.exe' $folder) { throw 'Foreign shortcut accepted.' }
$task.Actions.Execute = 'other.exe'
if (Test-OrphanedPoc $service $task $ui $folder) { throw 'Foreign task accepted.' }
Write-Output 'Installer path and orphan detection tests passed.'
