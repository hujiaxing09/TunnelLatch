#Requires -Version 5.1
# Load only the path and registration checks, never the installer body.
$ErrorActionPreference = 'Stop'
foreach ($name in 'Install.ps1','Uninstall.ps1') {
    $tokens = $errors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile(
        (Join-Path $PSScriptRoot $name), [ref]$tokens, [ref]$errors)
    if ($errors) { throw $errors[0] }
    $lockFn = $ast.EndBlock.Statements | Where-Object {
        $_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -eq 'Enter-SetupLock'
    }
    if (!$lockFn) { throw "Missing setup lock in $name" }
    if ($name -eq 'Uninstall.ps1' -and $lockFn.Extent.Text -cne $lockSource) { throw 'Lock protocol mismatch.' }
    $lockSource = $lockFn.Extent.Text
    if ($name -eq 'Install.ps1') {
        foreach ($node in $ast.EndBlock.Statements) {
            if ($node -is [Management.Automation.Language.FunctionDefinitionAst] -and
                $node.Name -in 'Test-OrphanedPoc','Get-InstallFolder','Get-WeakParent','Get-UpdateFolder','Assert-UpdateSource',
                    'Test-ProtectedAcl','Move-InstallFile','New-UpdateBackup','Get-BackupVersion','Restore-PreviousFiles',
                    'New-InstallJunction','Remove-InstallJunction','Invoke-Rollback','Remove-InstallFile') {
                . ([scriptblock]::Create($node.Extent.Text))
            }
        }
    }
}

# Use a unique name so a test cannot delay a real setup.
$testName = 'Local\TunnelLatch.Test.' + [guid]::NewGuid()
. ([scriptblock]::Create($lockSource.Replace('Global\TunnelLatch.Setup', $testName)))
$first = Enter-SetupLock
try {
    $message = ''
    try { $other = Enter-SetupLock; $other.Dispose() } catch { $message = "$_" }
    if ($message -notmatch '正在进行') { throw 'Concurrent setup was not refused.' }
} finally { $first.Dispose() }
(Enter-SetupLock).Dispose()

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
    @('0.2.1', $image, '备份.*卸载'),
    @('0.2.4', $image, '备份.*卸载'),
    @('0.2.4.9', $image, '备份.*卸载'),
    @('0.2.5', $image, '配置文件缺失'),
    @('0.2.10', $image, '配置文件缺失'),
    @('1.0.0', $image, '配置文件缺失'),
    @('1.0.1', $image, '已安装更高版本'),
    @('unknown', $image, '安装信息不完整'),
    @('0.2.5', '"C:\Other\tlservice.exe"', '服务路径与安装记录不符'),
    @('0.2.5', '', '服务路径与安装记录不符')
)) {
    $entry = @{ DisplayVersion = $case[0]; RuntimeDirectory = $folder; InstallLocation = 'D:\Alias' }
    $message = ''
    try { $null = Get-UpdateFolder $entry $case[1] '1.0.0' } catch { $message = "$_" }
    if ($message -notmatch $case[2]) { throw "Unexpected update decision for $($case[0]): $message" }
}
# Keep the real version, image and directory checks. Stand in for an
# administrator-owned installation without touching Program Files.
& {
    function Test-Path { param($LiteralPath, $PathType) $LiteralPath -eq (Join-Path $folder 'policy.toml') }
    function Get-WeakParent { return $null }
    function Get-Acl { param($LiteralPath) $acl }
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetSecurityDescriptorSddlForm("O:BAD:P$system")
    foreach ($version in '0.2.5','0.2.6','1.0.0') {
        $entry = @{ DisplayVersion = $version; RuntimeDirectory = $folder }
        if ((Get-UpdateFolder $entry $image '1.0.0') -ne $folder) { throw "Valid update from $version rejected." }
    }
}
$scratch = Join-Path ([IO.Path]::GetTempPath()) ('TunnelLatch-' + [guid]::NewGuid())
$target = Join-Path $scratch 'Target'
$aliasPath = Join-Path $scratch 'Custom Path'
New-Item -ItemType Directory -Path $target | Out-Null
try {
    New-Item -ItemType Directory -Path $aliasPath | Out-Null
    $unexpected = Join-Path $aliasPath 'new-file.txt'
    [IO.File]::WriteAllText($unexpected, 'keep')
    [IO.File]::SetAttributes($unexpected, [IO.FileAttributes]::Hidden)
    $message = ''
    try { New-InstallJunction $aliasPath $target -ReplaceEmpty } catch { $message = "$_" }
    if ($message -notmatch '已有文件' -or [IO.File]::ReadAllText($unexpected) -ne 'keep') {
        throw 'An occupied folder must survive the final check.'
    }
    [IO.File]::Delete($unexpected)
    New-InstallJunction $aliasPath $target -ReplaceEmpty
    $file = Join-Path $target 'marker'
    [IO.File]::WriteAllText($file, 'ok')
    if ([IO.File]::ReadAllText((Join-Path $aliasPath 'marker')) -ne 'ok') { throw 'Invalid junction.' }
    $rejected = $false
    try { $null = Get-InstallFolder $aliasPath } catch { $rejected = $true }
    if (!$rejected) { throw 'Pre-existing junction accepted.' }
    $rejected = $false
    try { New-InstallJunction $aliasPath $target -ReplaceEmpty } catch { $rejected = $true }
    if (!$rejected) { throw 'Existing junction replaced.' }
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

# Simulate interrupted upgrade and rollback with real file moves, but no
# changes to the system registry, service or WFP. Exercise both 5.1 and pwsh.
& {
    function New-ProtectedFolder([string] $Path) { [IO.Directory]::CreateDirectory($Path) | Out-Null }
    function Set-RegisteredVersion([string] $Version) {
        if ($state.FailWrite) { throw 'simulated registry failure' }
        $state.Version = $Version
    }
    $folder = Join-Path ([IO.Path]::GetTempPath()) ('TunnelLatch-Update-' + [guid]::NewGuid())
    $new = Join-Path $folder 'setup-new'
    $old = Join-Path $folder 'setup-old'
    $done = Join-Path $folder 'setup-done'
    $installLog = Join-Path $folder 'install.log'
    $policy = Join-Path $folder 'policy.toml'
    $package = @('app.exe', 'service.exe')
    $SetupVersion = '1.0.0'
    $state = @{ Version = '0.2.5'; FailWrite = $false }
    New-ProtectedFolder $new
    try {
        [IO.File]::WriteAllText($policy, 'initial')
        foreach ($file in $package) { [IO.File]::WriteAllText((Join-Path $folder $file), 'old') }
        foreach ($interrupted in $true,$false) {
            New-UpdateBackup $state.Version
            foreach ($file in $package) {
                Move-InstallFile (Join-Path $folder $file) (Join-Path $old $file)
                [IO.File]::WriteAllText((Join-Path $folder $file), 'new')
            }
            Set-RegisteredVersion $SetupVersion
            if ($interrupted) {
                # Power lost after DisplayVersion changed, before the commit.
                [IO.File]::WriteAllText($policy, 'after reboot')
                if ((Get-BackupVersion) -ne '0.2.5') { throw 'Lost source version.' }
                $state.FailWrite = $true
                $message = ''
                try { Restore-PreviousFiles } catch { $message = "$_" }
                if ($message -ne 'simulated registry failure' -or !(Test-Path -LiteralPath $old)) {
                    throw 'A failed restore lost the pending transaction.'
                }
                $state.FailWrite = $false
                Restore-PreviousFiles
            } else {
                # A fresh retry also fails after the new version is written.
                [IO.File]::WriteAllText($policy, 'failed retry')
                Restore-PreviousFiles -Configuration
            }
            if ($state.Version -ne '0.2.5' -or [IO.File]::ReadAllText($policy) -ne 'after reboot') {
                throw 'Registry or policy was not recovered.'
            }
            foreach ($file in $package) {
                if ([IO.File]::ReadAllText((Join-Path $folder $file)) -ne 'old') { throw 'Wrong restored file.' }
            }
            [IO.Directory]::Delete($done, $true)
        }
        New-ProtectedFolder $old
        [IO.File]::WriteAllText($installLog, '2026-12-30T10:00:00 Update 0.2.3 to 0.2.4 in C:\App.')
        # A newer registry value cannot make an old uninstaller safe to restore.
        $state.Version = $SetupVersion
        $saved = Join-Path $old 'app.exe'
        [IO.File]::WriteAllText($saved, 'legacy')
        foreach ($source in 'log','marker') {
            if ($source -eq 'marker') { [IO.File]::WriteAllText((Join-Path $old 'previous-version'), '0.2.4') }
            $message = ''
            try { Restore-PreviousFiles } catch { $message = "$_" }
            if ($message -notmatch '备份.*卸载' -or $state.Version -ne $SetupVersion -or
                [IO.File]::ReadAllText($saved) -ne 'legacy') { throw 'Legacy restore was not blocked.' }
        }
        [IO.File]::WriteAllText((Join-Path $old 'previous-version'), 'invalid')
        $message = ''
        try { Restore-PreviousFiles } catch { $message = "$_" }
        if ($message -notmatch '无法确认' -or !(Test-Path -LiteralPath $old)) { throw 'Damaged backup accepted.' }
    } finally { [IO.Directory]::Delete($folder, $true) }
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
Write-Output 'Installer path, lock, interrupted update, permission, rollback and orphan detection tests passed.'
