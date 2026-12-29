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
                $node.Name -in 'Test-OrphanedPoc','Get-InstallFolder','Get-WeakParent','Get-UpdateFolder',
                    'Test-ProtectedAcl','Move-InstallFile',
                    'New-InstallJunction','Remove-InstallJunction','Invoke-Rollback','Remove-InstallFile') {
                . ([scriptblock]::Create($node.Extent.Text))
            }
        }
    }
}

# Parent folders, then installed files. The last field is the expected result
# for each. S-1-5-21-1-2-3-1001 stands for the installing account.
$system = '(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
foreach ($case in @(
    @("O:BAD:P$system(A;;0x1200a9;;;BU)", $true, $true),
    @("O:SYD:P$system", $true, $true),
    @("O:BAD:P$system(A;OICI;FA;;;S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464)", $true, $true),
    # Users may add folders next to ours, but not files into ours.
    @("O:BAD:P$system(A;;0x4;;;AU)", $true, $false),
    @("O:BAD:P$system(A;OICIIO;0x1301bf;;;AU)", $true, $true),
    @("O:BAD:P$system(A;OICI;0x1301bf;;;AU)", $false, $false),
    @("O:BAD:P$system(A;;0x40;;;BU)", $false, $false),
    @("O:BAD:P$system(A;;WD;;;BU)", $false, $false),
    @("O:BAD:P$system(A;;GA;;;WD)", $false, $false),
    # The unelevated processes of an administrator have this SID as well.
    @("O:BAD:P$system(A;OICI;FA;;;S-1-5-21-1-2-3-1001)", $false, $false),
    @("O:S-1-5-21-1-2-3-1001D:P$system", $false, $false),
    # An owner limited by OWNER RIGHTS cannot change the ACL.
    @("O:S-1-5-21-1-2-3-1001D:P$system(A;OICI;RC;;;OW)", $true, $true),
    @("O:S-1-5-21-1-2-3-1001D:P$system(A;OICI;WD;;;OW)", $false, $false)
)) {
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetSecurityDescriptorSddlForm($case[0])
    if ((Test-ProtectedAcl $acl) -ne $case[1]) { throw "Unexpected parent result: $($case[0])" }
    if ((Test-ProtectedAcl $acl -Contents) -ne $case[2]) { throw "Unexpected content result: $($case[0])" }
}

# One failed step must not hide the others. A failed service step keeps files.
foreach ($required in $false,$true) {
    $done = [Collections.Generic.List[string]]::new()
    $steps = [Collections.Generic.Stack[object]]::new()
    $steps.Push([pscustomobject]@{ Name = 'files'; Required = $false; Action = { $done.Add('files') } })
    $steps.Push([pscustomobject]@{ Name = 'service'; Required = $required; Action = { throw 'busy' } })
    $steps.Push([pscustomobject]@{ Name = 'shortcut'; Required = $false; Action = { $done.Add('shortcut'); 'native output' } })
    $steps.Push([pscustomobject]@{ Name = 'task'; Required = $false; Action = { throw 'denied' } })
    $problems = @(Invoke-Rollback $steps)
    if (($problems -join '|') -ne 'task: denied|service: busy') { throw "Unexpected rollback report: $problems" }
    $expected = if ($required) { 'shortcut' } else { 'shortcut files' }
    if (($done -join ' ') -ne $expected) { throw "Unexpected rollback steps: $done" }
}

$folder = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) ('TunnelLatch Test ' + [guid]::NewGuid())
if ((Get-InstallFolder $folder) -ne $folder) { throw 'Valid folder rejected.' }
foreach ($bad in 'C:\','relative','\\host\share','C:\test\..','C:\test\.. \x',$PSScriptRoot) {
    $rejected = $false
    try { $null = Get-InstallFolder $bad } catch { $rejected = $true }
    if (!$rejected) { throw "Unsafe or occupied folder accepted: $bad" }
}
# An update in place is refused before any change unless everything matches.
$image = '"' + (Join-Path $folder 'tlservice.exe') + '"'
foreach ($case in @(
    @('0.2.3', $image, 'configuration file is missing'),
    @('0.2.10', $image, 'newer version'),
    @('unknown', $image, 'not registered correctly'),
    @('0.2.3', '"C:\Other\tlservice.exe"', 'does not belong'),
    @('0.2.3', '', 'does not belong')
)) {
    $entry = @{ DisplayVersion = $case[0]; RuntimeDirectory = $folder; InstallLocation = 'D:\Alias' }
    $message = ''
    try { $null = Get-UpdateFolder $entry $case[1] '0.2.4' } catch { $message = "$_" }
    if ($message -notmatch $case[2]) { throw "Unexpected update decision for $($case[0]): $message" }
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
    $moved = Join-Path $scratch 'Moved'
    Move-InstallFile $target $moved
    Move-InstallFile (Join-Path $moved 'marker') (Join-Path $scratch 'marker')
    Move-InstallFile (Join-Path $scratch 'marker') (Join-Path $moved 'marker')
    Move-InstallFile $moved $target
    if ([IO.File]::ReadAllText($file) -ne 'ok') { throw 'Move failed.' }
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
Write-Output 'Installer path, update, permission, rollback and orphan detection tests passed.'
