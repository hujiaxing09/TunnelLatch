#Requires -Version 5.1
[CmdletBinding()]
param([switch] $Launch, [switch] $AutoStart, [string] $SetupVersion, [string] $InstallDir, [switch] $CheckOnly,
    [switch] $CheckPathOnly, [string] $ErrorFile, [string] $ExpectedVersion)
$ErrorActionPreference = 'Stop'
# Accept write access for SYSTEM, Administrators and TrustedInstaller only. The
# installing account is not trusted: its unelevated processes use the same SID.
function Test-ProtectedAcl([Security.AccessControl.FileSystemSecurity] $Acl, [switch] $Contents) {
    $sid = [Security.Principal.SecurityIdentifier]
    $trusted = 'S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
    $rights = 'Delete,DeleteSubdirectoriesAndFiles,ChangePermissions,TakeOwnership'
    if ($Contents) { $rights += ',WriteData,AppendData,WriteAttributes,WriteExtendedAttributes' }
    # An ACE can also hold unmapped GENERIC_ALL and GENERIC_WRITE bits.
    $unsafe = [int][Security.AccessControl.FileSystemRights]$rights -bor 0x50000000
    $ownerLimited = $false
    foreach ($rule in $Acl.GetAccessRules($true, $true, $sid)) {
        if ($rule.AccessControlType -ne 'Allow' -or
            ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)) { continue }
        # OWNER RIGHTS replaces the implicit right of an owner to change the ACL.
        if ($rule.IdentityReference.Value -eq 'S-1-3-4') { $ownerLimited = $true }
        if ($rule.IdentityReference.Value -notin $trusted -and ([int]$rule.FileSystemRights -band $unsafe)) {
            return $false
        }
    }
    $owner = $Acl.GetOwner($sid)
    return $ownerLimited -or ($owner -and $owner.Value -in $trusted)
}

function New-ProtectedFolder([string] $Path) {
    # Apply the ACL while creating the folder. Setting it afterwards would let
    # another process keep a handle opened with the inherited rights.
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetSecurityDescriptorSddlForm(
        'O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;RC;;;OW)(A;;0x1200a9;;;BU)')
    if (Test-Path -LiteralPath $Path) { throw "安装期间目录已被其他程序创建，请检查目录后重试。$Path" }
    if ($PSVersionTable.PSVersion.Major -ge 6) {
        $null = [IO.FileSystemAclExtensions]::CreateDirectory($acl, $Path)
    } else {
        $null = [IO.Directory]::CreateDirectory($Path, $acl)
    }
    # CreateDirectory also succeeds for a folder created by someone else.
    $item = Get-Item -LiteralPath $Path -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        !(Test-ProtectedAcl (Get-Acl -LiteralPath $Path) -Contents) -or (Get-ChildItem -LiteralPath $Path -Force)) {
        throw "无法保护安装目录，请使用默认安装位置。$Path"
    }
}

# The topmost parent that a standard process can replace, if there is one.
function Get-WeakParent([string] $Path) {
    $weak = $null
    for ($dir = [IO.DirectoryInfo]::new($Path); $dir; $dir = $dir.Parent) {
        if ($dir.Exists -and ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "路径中包含目录联接或符号链接，请改用普通目录。$dir"
        }
        if ($dir.Exists -and $dir.FullName -ne $Path) {
            # A service executable must not be replaceable by renaming its parent.
            if (!(Test-ProtectedAcl (Get-Acl -LiteralPath $dir.FullName))) { $weak = $dir.FullName }
            if ($dir.FullName -eq [Environment]::GetFolderPath('ProgramFiles')) { break }
        }
    }
    return $weak
}

function Get-InstallFolder([string] $Path) {
    if ($Path -notmatch '^[a-z]:\\[^\\]' -or $Path.Substring(2) -match '[:*?"<>|/]' -or
        $Path -match '[. ](\\|$)' -or $Path.Length -gt 215) {
        throw '请选择本机专用目录，路径不超过 215 个字符，不能使用盘符根目录、相对路径或特殊字符。'
    }
    $full = [IO.Path]::GetFullPath($Path).TrimEnd('\')
    $drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($full))
    if ($drive.DriveType -ne 'Fixed' -or $drive.DriveFormat -notin 'NTFS','ReFS') {
        throw '请选择使用 NTFS 或 ReFS 的本机固定磁盘。'
    }
    $weak = Get-WeakParent $full
    if ((Test-Path -LiteralPath $full) -and
        (!(Test-Path -LiteralPath $full -PathType Container) -or (Get-ChildItem -LiteralPath $full -Force))) {
        throw "目标路径已被占用或目录非空（含隐藏文件）。请另选空目录，不要删除个人文件。$full"
    }
    if (!$weak) { return $full }

    # Never let SCM, the login task or the uninstaller execute through a
    # user-replaceable parent. Publish a directory junction for access only.
    $safe = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'TunnelLatch'
    if ($full -eq $safe -or $drive.Name -ne [IO.Path]::GetPathRoot($safe) -or
        ![IO.Directory]::Exists([IO.Path]::GetDirectoryName($full))) {
        throw "上级目录 $weak 权限过宽，无法安全安装到 $full。请使用默认目录 $safe，或在系统盘已有文件夹下选择专用空目录。"
    }
    return Get-InstallFolder $safe
}

function New-InstallJunction([string] $Path, [string] $Target, [switch] $ReplaceEmpty) {
    # Build the junction in a trusted directory, then rename without replacing
    # a destination that appeared since the preflight. Never recurse here.
    $temp = Join-Path ([IO.Path]::GetDirectoryName($Target)) ('TunnelLatch-' + [guid]::NewGuid())
    New-Item -ItemType Junction -Path $temp -Target $Target | Out-Null
    try {
        if ($ReplaceEmpty) {
            # Recheck the entire path immediately before the non-recursive delete.
            # Do not grant rights or write through a user-controlled alias.
            $null = Get-WeakParent $Path
            if (Get-ChildItem -LiteralPath $Path -Force) {
                throw "目录中已有文件，未替换该目录。请选择专用空目录。$Path"
            }
            [IO.Directory]::Delete($Path, $false)
        }
        try {
            [IO.Directory]::Move($temp, $Path)
        } catch {
            if ($ReplaceEmpty -and !(Test-Path -LiteralPath $Path)) {
                New-Item -ItemType Directory -Path $Path | Out-Null
            }
            throw
        }
    } finally {
        if ([IO.Directory]::Exists($temp)) { [IO.Directory]::Delete($temp, $false) }
    }
}

function Remove-InstallJunction([string] $Path, [string] $Target) {
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if ($item.LinkType -eq 'Junction' -and @($item.Target)[0] -eq $Target) {
        [IO.Directory]::Delete($Path, $false)
    }
}

# Only reuse a stopped orphan from the original PoC. The WFP preflight
# below must also succeed before any registration is changed.
function Test-OrphanedPoc($Service, $Task, [string] $ShortcutTarget, [string] $DefaultDir) {
    $oldUi = Join-Path $DefaultDir 'TunnelLatch.exe'
    if (!$Service -or $Service.State -ne 'Stopped' -or $Service.DisplayName -ne 'TunnelLatch (PoC)' -or
        $Service.PathName -ne ('"' + (Join-Path $DefaultDir 'tlservice.exe') + '"') -or
        $Service.StartName -ne 'LocalSystem' -or $Service.StartMode -ne 'Auto' -or
        $Service.ServiceType -ne 'Own Process' -or (Test-Path -LiteralPath $DefaultDir)) { return $false }
    if ($ShortcutTarget -and $ShortcutTarget -ne $oldUi) { return $false }
    if ($Task -and (@($Task.Actions).Count -ne 1 -or $Task.Actions.Execute -ne $oldUi -or
        $Task.Actions.Arguments -ne '--tray' -or $Task.State -eq 'Running')) { return $false }
    return $true
}

function Stop-TunnelService {
    # Disabled also cancels a restart that SCM has already scheduled.
    Set-Service -Name TunnelLatch -StartupType Disabled
    $service = Get-Service -Name TunnelLatch
    try {
        for ($i = 0; $i -lt 35 -and $service.Status -eq 'StartPending'; $i++) {
            Start-Sleep -Seconds 1
            $service.Refresh()
        }
        if ($service.Status -ne 'Stopped') {
            Stop-Service -Name TunnelLatch
            $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
        }
    } finally {
        $service.Dispose()
    }
}

# Restart after 5 and 30 seconds, then every 2 minutes. An hour without a
# failure starts over. The flag covers a service that reports an error and
# stops. A requested stop always reports success and is never restarted.
function Set-ServiceRecovery {
    & $sc failure TunnelLatch reset= 3600 actions= restart/5000/restart/30000/restart/120000 | Out-Host
    if ($LASTEXITCODE) { throw '无法设置服务自动恢复，请核对服务管理权限。' }
    & $sc failureflag TunnelLatch 1 | Out-Host
    if ($LASTEXITCODE) { throw '无法为服务异常退出设置重启策略。' }
    $key = 'HKLM:\SYSTEM\CurrentControlSet\Services\TunnelLatch'
    if ((Get-ItemPropertyValue -LiteralPath $key -Name FailureActionsOnNonCrashFailures) -ne 1 -or
        !(Get-ItemPropertyValue -LiteralPath $key -Name FailureActions)) {
        throw '服务恢复设置未保存，请检查系统策略。'
    }
}

function Remove-InstallFile([string] $Path) {
    # Virus scanners and exiting processes hold new files for a moment.
    for ($i = 1; Test-Path -LiteralPath $Path -PathType Leaf; $i++) {
        try { Remove-Item -LiteralPath $Path -Force -ErrorAction Stop }
        catch {
            if ($i -ge 10) { throw }
            Start-Sleep -Milliseconds 300
        }
    }
}

# Undo every independent step even if one fails. A failed required step ends
# the rollback: the older steps would remove files that it still needs.
function Invoke-Rollback($Steps) {
    while ($Steps.Count) {
        $undoStep = $Steps.Pop()
        try { & $undoStep.Action | Out-Host }
        catch {
            "$($undoStep.Name): $_"
            if ($undoStep.Required) { return }
        }
    }
}

function Move-InstallFile([string] $Path, [string] $Destination) {
    # A move on the same volume keeps the file and its permissions intact.
    for ($i = 1; ; $i++) {
        try {
            if ([IO.Directory]::Exists($Path)) { [IO.Directory]::Move($Path, $Destination) }
            else { [IO.File]::Move($Path, $Destination) }
            return
        }
        catch {
            if ($i -ge 10) { throw }
            Start-Sleep -Milliseconds 300
        }
    }
}

# Earlier uninstallers can remove service files and rollback data without
# taking Global\TunnelLatch.Setup. Never activate them during recovery either.
function Assert-UpdateSource([version] $Source) {
    if ($Source -lt [version]'0.2.5') {
        throw "版本 $Source 的卸载程序可能与更新同时运行，无法原地更新。请先备份 policy.toml 和日志，退出受保护的应用和托盘界面，完成旧版卸载后再安装。"
    }
}

function Get-UpdateFolder($Entry, [string] $ImagePath, [string] $Version) {
    $path = if ($Entry.RuntimeDirectory) { $Entry.RuntimeDirectory } else { $Entry.InstallLocation }
    $installed = $null
    if ($path -notmatch '^[a-z]:\\[^\\]' -or ![version]::TryParse($Entry.DisplayVersion, [ref]$installed)) {
        throw '旧版安装信息不完整，请备份配置并卸载旧版后重试。'
    }
    Assert-UpdateSource $installed
    if ($installed -gt [version]$Version) {
        throw "已安装更高版本 $installed。如需降级到 $Version，请先备份配置并卸载旧版。"
    }
    $path = [IO.Path]::GetFullPath($path).TrimEnd('\')
    if ($ImagePath -ne ('"' + (Join-Path $path 'tlservice.exe') + '"')) {
        throw '服务路径与安装记录不符，请核对并卸载旧版后重试。'
    }
    foreach ($name in 'uninstall.state','driver-build.json') {
        if (Test-Path -LiteralPath (Join-Path $path $name)) {
            throw "检测到旧版残留 $name，请先完成卸载。"
        }
    }
    if (!(Test-Path -LiteralPath (Join-Path $path 'policy.toml') -PathType Leaf)) {
        throw '配置文件缺失，请先检查备份，再卸载旧版。'
    }
    $weak = Get-WeakParent $path
    if ($weak) { throw "原安装位置的上级目录 $weak 权限过宽，请备份配置并卸载后改用默认目录。" }
    # Do not carry over a configuration that another process could have changed.
    foreach ($item in $path,(Join-Path $path 'policy.toml')) {
        if (!(Test-ProtectedAcl (Get-Acl -LiteralPath $item) -Contents)) {
            throw "普通用户可修改 $item。请备份配置并卸载后改用默认目录。"
        }
    }
    return $path
}

function Stop-Interface([string] $Path, [string] $Quit) {
    $images = 'TunnelLatch.exe','tlprobe.exe','tlctl.exe','tlrecover.exe' | ForEach-Object { Join-Path $Path $_ }
    $running = { @(Get-Process -Name TunnelLatch,tlprobe,tlctl,tlrecover -ErrorAction SilentlyContinue |
        Where-Object { $_.Path -in $images }) }
    if (!(& $running)) { return }
    # Versions from 0.2.4 quit on request and remove their tray icon.
    try { Start-Process -FilePath $Quit -ArgumentList '--quit' -Wait } catch { Write-Warning "$_" }
    for ($i = 0; $i -lt 10 -and (& $running); $i++) { Start-Sleep -Milliseconds 300 }
    & $running | Stop-Process -Force -ErrorAction SilentlyContinue
    for ($i = 0; $i -lt 20 -and (& $running); $i++) { Start-Sleep -Milliseconds 250 }
    if (& $running) { throw '请从托盘退出 TunnelLatch，关闭 tlprobe 等工具后重新运行安装包。' }
}

function Set-DesktopAccess([string] $Path, [string[]] $Names) {
    foreach ($name in $Names) {
        & "$env:SystemRoot\System32\icacls.exe" (Join-Path $Path $name) /grant:r '*S-1-5-32-545:RX' | Out-Host
        if ($LASTEXITCODE) { throw "无法为 $name 设置读取和执行权限，请检查目录权限。" }
    }
}

function Register-LoginTask([string] $Path, [bool] $Enabled, [bool] $Replace) {
    $user = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    $action = New-ScheduledTaskAction -Execute (Join-Path $Path 'TunnelLatch.exe') -Argument '--tray' -WorkingDirectory $Path
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $user
    $principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -Disable:(!$Enabled) -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Register-ScheduledTask -Force:$Replace -TaskName 'TunnelLatch UI' -Action $action -Trigger $trigger -Principal $principal -Settings $settings | Out-Null
}

function Save-Shortcut([string] $Path) {
    $shortcut = (New-Object -ComObject WScript.Shell).CreateShortcut($link)
    $shortcut.TargetPath = Join-Path $Path 'TunnelLatch.exe'
    $shortcut.WorkingDirectory = $Path
    $shortcut.Save()
}

function Set-TunnelLatchImage([string] $ImagePath, [string] $DisplayName) {
    $change = Invoke-CimMethod -InputObject $oldService -MethodName Change -Arguments @{
        PathName = $ImagePath
        DisplayName = $DisplayName
    }
    if ($change.ReturnValue -ne 0) { throw "更新服务失败，错误码 $($change.ReturnValue)" }
}

# Publish a complete backup header before moving the first live file. A crash
# while copying the policy leaves only disposable files under setup-new.
function New-UpdateBackup([string] $Version) {
    $header = Join-Path $new 'backup'
    New-ProtectedFolder $header
    Copy-Item -LiteralPath (Join-Path $folder 'policy.toml') -Destination $header
    $stream = [IO.File]::Open((Join-Path $header 'previous-version'), 'CreateNew', 'Write', 'None')
    try {
        $bytes = [Text.Encoding]::ASCII.GetBytes($Version)
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush($true)
    } finally { $stream.Dispose() }
    Move-InstallFile $header $old
}

function Get-BackupVersion {
    $value = $null
    $marker = Join-Path $old 'previous-version'
    if (Test-Path -LiteralPath $marker -PathType Leaf) {
        $value = [IO.File]::ReadAllText($marker)
    } else {
        # 0.2.4 recorded the source only in its protected install log.
        $line = Select-String -ErrorAction SilentlyContinue -LiteralPath $installLog -Pattern '^\S+ Update ([0-9.]+) to [0-9.]+ in ' |
            Select-Object -Last 1
        if ($line) { $value = $line.Matches[0].Groups[1].Value }
    }
    $parsed = $null
    if (!$value -or ![version]::TryParse($value, [ref]$parsed) -or $parsed -gt [version]$SetupVersion) {
        throw "无法确认中断前的版本。已保留备份，请核对 $old 和 $installLog，勿删除备份。"
    }
    Assert-UpdateSource $parsed
    return $value
}

function Set-RegisteredVersion([string] $Version) {
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($arp.Substring('HKLM:\'.Length), $true)
    if (!$key) { throw '找不到卸载登记项，无法保存版本号。请保留备份并检查安装状态。' }
    try {
        $key.SetValue('DisplayVersion', $Version)
        $key.Flush()
    } finally { $key.Dispose() }
}

function Restore-PreviousFiles([switch] $Configuration) {
    if (![IO.Directory]::Exists($old)) { return }
    $previous = Get-BackupVersion
    $names = $package
    # Preserve policy edits made since a reboot. Only a failure in the
    # current transaction rolls back its own configuration snapshot.
    if ($Configuration) { $names += 'policy.toml' }
    foreach ($name in $names) {
        $saved = Join-Path $old $name
        if (Test-Path -LiteralPath $saved -PathType Leaf) {
            Remove-InstallFile (Join-Path $folder $name)
            Move-InstallFile $saved (Join-Path $folder $name)
        }
    }
    # Keep the marker until BOTH files and registry are restored. A second
    # interruption can repeat the operation even if all files already moved.
    Set-RegisteredVersion $previous
    Move-InstallFile $old $done
}

# Reserving the kernel object by name is atomic across Windows sessions.
# Even a killed PowerShell process releases its handle. Never wait and then
# run a second, stale installation plan.
function Enter-SetupLock {
    $created = $false
    try {
        $handle = [Threading.Mutex]::new($false, 'Global\TunnelLatch.Setup', [ref]$created)
    } catch [UnauthorizedAccessException] {
        throw '无法获取安装锁。请等待其他账户的 TunnelLatch 安装或卸载结束后重试。'
    }
    if (!$created) {
        $handle.Dispose()
        throw '另一个 TunnelLatch 安装、更新或卸载正在进行。请等它结束后再试。'
    }
    return $handle
}

$setupLock = $null
try {
    $setupLock = Enter-SetupLock
    if (-not [Environment]::Is64BitProcess) { throw '请使用 64 位 PowerShell。' }
    $principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    $elevated = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (!$CheckOnly -and !$CheckPathOnly -and !$elevated) {
        throw '请以管理员身份重新运行安装包。'
    }
    $defaultDir = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'TunnelLatch'
    if (!$InstallDir) { $InstallDir = $defaultDir }
    $arp = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\TunnelLatch'
    $serviceKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\TunnelLatch'
    # The setup program updates an installation of its own in place. The folder
    # that was chosen for the first installation stays in use.
    $entry = if ($SetupVersion) { Get-ItemProperty -LiteralPath $arp -ErrorAction SilentlyContinue }
    if (($ExpectedVersion -eq 'fresh' -and $entry) -or
        ($ExpectedVersion -and $ExpectedVersion -ne 'fresh' -and $ExpectedVersion -ne $entry.DisplayVersion) -or
        ($entry -and $CheckPathOnly)) {
        throw '安装状态已变化。请关闭此窗口，重新运行安装包。'
    }
    if ($entry) {
        $service = Get-ItemProperty -LiteralPath $serviceKey -ErrorAction SilentlyContinue
        $folder = Get-UpdateFolder $entry $service.ImagePath $SetupVersion
        $location = $entry.InstallLocation
    } else {
        $folder = Get-InstallFolder $InstallDir
        $location = [IO.Path]::GetFullPath($InstallDir).TrimEnd('\')
        $replaceEmpty = $folder -ne $location -and [IO.Directory]::Exists($location)
        if ($CheckPathOnly) { return }
    }
    if ($folder -ne $location -and !$SetupVersion -and !$CheckOnly) {
        throw '此路径需要目录联接，请使用 EXE 安装包或选择默认目录。'
    }
    $logDir = Join-Path $folder 'log'
    $link = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'TunnelLatch.lnk'
    $oldService = Get-CimInstance -ClassName Win32_Service -Filter "Name='TunnelLatch'"
    $oldTask = Get-ScheduledTask -TaskName 'TunnelLatch UI' -TaskPath '\' -ErrorAction SilentlyContinue
    $oldLink = $null
    $oldTarget = ''
    if (Test-Path -LiteralPath $link) {
        $oldTarget = (New-Object -ComObject WScript.Shell).CreateShortcut($link).TargetPath
        if (!$oldTarget -or ((Get-Item -LiteralPath $link).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw '开始菜单快捷方式异常，请检查 TunnelLatch.lnk 后重试。'
        }
        $oldLink = [IO.File]::ReadAllBytes($link)
    }
    $repair = Test-OrphanedPoc $oldService $oldTask $oldTarget $defaultDir
    if (!$entry -and ((Test-Path -LiteralPath $arp) -or (!$repair -and ($oldService -or $oldTask -or $oldLink)))) {
        throw '检测到旧版服务、启动任务或快捷方式，请先用旧版卸载程序完成卸载。'
    }
    $sys = Join-Path $env:SystemRoot 'System32\drivers\TunnelLatchTree.sys'
    if ((Test-Path -LiteralPath $sys) -or (Test-Path -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\TunnelLatchTree')) {
        throw '检测到旧版 TunnelLatchTree 驱动，请先检查并卸载旧版。'
    }
    if ([Environment]::OSVersion.Version.Build -lt 19041) { throw '需要 Windows 10 2004 或更新版本。' }
    $manifest = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'binaries.json') -Raw | ConvertFrom-Json
    $files = 'TunnelLatch.exe','tlservice.exe','tlctl.exe','tlrecover.exe','tlprobe.exe'
    foreach ($file in $files) {
        $hash = (Get-FileHash -LiteralPath (Join-Path $PSScriptRoot $file) -Algorithm SHA256).Hash
        if ($manifest.$file -ne $hash) { throw "安装包文件 $file 校验失败，请重新获取安装包。" }
    }
    $ctl = Join-Path $PSScriptRoot 'tlctl.exe'
    if ($elevated) {
        & $ctl doctor
        if ($LASTEXITCODE -ne 0) { throw '基础筛选引擎（BFE）检查失败，请确认该服务正在运行并以管理员身份重试。' }
    } else {
        Write-Warning 'Read-only check: BFE layer access requires elevation. Setup will verify it before making changes.'
    }
    if ($entry) {
        $old = Join-Path $folder 'setup-old'
        $installLog = Join-Path $logDir 'install.log'
        $from = $entry.DisplayVersion
        $interrupted = [IO.Directory]::Exists($old)
        # DisplayVersion can already contain the uncommitted target.
        if ($interrupted) { $from = Get-BackupVersion }
        if ($CheckOnly) {
            Write-Output "Package, path and permission checks passed. Update $from to $SetupVersion in $folder. No changes made."
            return
        }
    } else {
        & $ctl check-clean
        if ($LASTEXITCODE -ne 0) { throw '检测到残留的网络过滤策略或权限不足。请先用旧版卸载程序清理，再以管理员身份重试。未做更改。' }
    }
    if ($CheckOnly) {
        Write-Output "Package, path and policy checks passed. Location: $location. Runtime: $folder. Repair orphaned PoC: $repair. No changes made."
        return
    }

    $sc = "$env:SystemRoot\System32\sc.exe"
    $undo = [Collections.Generic.Stack[object]]::new()
    function Add-Undo([string] $Name, [scriptblock] $Action, [switch] $Required) {
        $undo.Push([pscustomobject]@{ Name = $Name; Action = $Action; Required = [bool]$Required })
    }

    if ($entry) {
        $new = Join-Path $folder 'setup-new'
        $done = Join-Path $folder 'setup-done'
        $package = $files + @('Uninstall.ps1','Uninstall.exe','THIRD_PARTY.txt')
        if ($interrupted) {
            try {
                Stop-Interface $folder (Join-Path $PSScriptRoot 'TunnelLatch.exe')
                try {
                    Stop-TunnelService
                    Restore-PreviousFiles
                } finally {
                    Set-Service -Name TunnelLatch -StartupType Automatic
                }
                Start-Service -Name TunnelLatch
            } catch {
                throw "上次更新中断，恢复 $from 未完成。请关闭相关程序后重新运行安装包。原因：$_"
            }
        }
        try {
            if (!(Test-Path -LiteralPath $logDir)) { New-Item -ItemType Directory -Path $logDir | Out-Null }
            Add-Content -LiteralPath $installLog -Encoding UTF8 -Value "$(Get-Date -Format o) Update $from to $SetupVersion in $folder."
            # Prepare and verify everything while the installed version still runs.
            foreach ($path in $new,$done) { if ([IO.Directory]::Exists($path)) { [IO.Directory]::Delete($path, $true) } }
            Add-Undo '临时文件' { if ([IO.Directory]::Exists($new)) { [IO.Directory]::Delete($new, $true) } }
            New-ProtectedFolder $new
            foreach ($name in $package) {
                Copy-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Destination $new
                if ($name -in $files -and
                    (Get-FileHash -LiteralPath (Join-Path $new $name) -Algorithm SHA256).Hash -ne $manifest.$name) {
                    throw "更新文件 $name 校验失败，请重新获取安装包。"
                }
            }
            Set-DesktopAccess $new 'TunnelLatch.exe','tlprobe.exe','Uninstall.exe','THIRD_PARTY.txt'
            foreach ($item in @(Get-Item -LiteralPath $new -Force) + @(Get-ChildItem -LiteralPath $new -File -Force)) {
                if (!(Test-ProtectedAcl (Get-Acl -LiteralPath $item.FullName) -Contents)) {
                    throw "普通用户可修改 $($item.FullName)，请使用受保护的安装目录。"
                }
            }
            Stop-Interface $folder (Join-Path $new 'TunnelLatch.exe')
            # The persistent deny rules stay in place while the service is stopped.
            # Listed programs are offline for that time, never unprotected.
            Add-Undo '恢复原版本' -Required {
                try {
                    Stop-TunnelService
                    Restore-PreviousFiles -Configuration
                } finally {
                    Set-Service -Name TunnelLatch -StartupType Automatic
                }
                Start-Service -Name TunnelLatch
            }
            Stop-TunnelService
            # After a power failure the service must start with whatever is there.
            Set-Service -Name TunnelLatch -StartupType Automatic
            New-UpdateBackup $from
            foreach ($name in $package) {
                $target = Join-Path $folder $name
                if (Test-Path -LiteralPath $target -PathType Leaf) { Move-InstallFile $target (Join-Path $old $name) }
                Move-InstallFile (Join-Path $new $name) $target
            }
            # Versions before 0.2.2 do not mark the Windows session. Without the
            # mark the service would forget instances that still have to exit.
            $session = [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey(
                'SYSTEM\CurrentControlSet\Services\TunnelLatch\BootSession',
                [Microsoft.Win32.RegistryKeyPermissionCheck]::Default,
                [Microsoft.Win32.RegistryOptions]::Volatile)
            if ($session) { $session.Dispose() }
            Start-Service -Name TunnelLatch
            & (Join-Path $folder 'tlctl.exe') status
            if ($LASTEXITCODE -ne 0) { throw '服务启动后未通过状态检查，请检查 BFE 服务和系统事件日志。' }
            Set-ServiceRecovery
            Set-RegisteredVersion $SetupVersion
            # One rename commits the update. Leftovers can no longer be restored.
            Move-InstallFile $old $done
        } catch {
            $failure = $_
            $problems = @(Invoke-Rollback $undo)
            Add-Content -LiteralPath $installLog -Encoding UTF8 -ErrorAction SilentlyContinue -Value "$(Get-Date -Format o) Update failed: $failure $($problems -join '; ')"
            if ($problems) {
                throw "更新失败，未完整恢复 $from。请重新运行此安装包。原因：$failure。回滚详情：$($problems -join '；')"
            }
            throw "更新失败，已保留或恢复版本 $from 和原配置。原因：$failure"
        }
        # The new version runs. Nothing below may undo it.
        try {
            foreach ($path in $new,$done) { if ([IO.Directory]::Exists($path)) { [IO.Directory]::Delete($path, $true) } }
            if (!$oldLink) { Save-Shortcut $folder }
            if (!$oldTask) { Register-LoginTask $folder ([bool]$AutoStart) $false }
        } catch { Write-Warning "The update is complete, but one item needs attention. $_" }
        Add-Content -LiteralPath $installLog -Encoding UTF8 -ErrorAction SilentlyContinue -Value "$(Get-Date -Format o) Update complete."
        Write-Output "Updated $from to $SetupVersion in $folder. Configuration, logs and startup setting kept."
        if ($Launch) {
            try { Start-Process -FilePath (Join-Path $folder 'TunnelLatch.exe') -WorkingDirectory $folder }
            catch { Write-Warning "Open TunnelLatch from the Start menu. $_" }
        }
        return
    }

    try {
        if (Test-Path -LiteralPath $folder) {
            # Recreate a selected empty folder. A handle opened by another process
            # would otherwise keep its old rights after the ACL is replaced.
            $oldAcl = Get-Acl -LiteralPath $folder
            [IO.Directory]::Delete($folder, $false)
            Add-Undo '原空目录' {
                New-Item -ItemType Directory -Path $folder | Out-Null
                Set-Acl -LiteralPath $folder -AclObject $oldAcl
            }
        }
        $missing = @()
        for ($dir = [IO.DirectoryInfo]::new($folder); $dir -and !$dir.Exists; $dir = $dir.Parent) {
            $missing = @($dir.FullName) + $missing
        }
        $created = [Collections.Generic.Stack[string]]::new()
        Add-Undo '安装目录' {
            while ($created.Count) { [IO.Directory]::Delete($created.Peek(), $false); $null = $created.Pop() }
        }
        foreach ($path in $missing) {
            New-ProtectedFolder $path
            $created.Push($path)
        }
        # Recheck every ancestor and the empty destination after creating them.
        if ((Get-InstallFolder $folder) -ne $folder) { throw '安装期间上级目录权限发生变化，请检查目录后重试。' }
        Add-Undo '安装文件' {
            foreach ($name in ($files + @('Uninstall.ps1','Uninstall.exe','THIRD_PARTY.txt','policy.toml','worker.lock','policy.tmp'))) {
                Remove-InstallFile (Join-Path $folder $name)
            }
            foreach ($name in 'install.log','events.log','previous.log','ui.log','ui-previous.log') {
                Remove-InstallFile (Join-Path $logDir $name)
            }
            if ([IO.Directory]::Exists($logDir)) { [IO.Directory]::Delete($logDir, $false) }
        }
        New-Item -ItemType Directory -Path $logDir | Out-Null
        $installLog = Join-Path $logDir 'install.log'
        Set-Content -LiteralPath $installLog -Encoding UTF8 -Value "$(Get-Date -Format o) Install $SetupVersion in $folder. Location: $location. Repair PoC: $repair"
        foreach ($file in $files) {
            $target = Join-Path $folder $file
            Copy-Item -LiteralPath (Join-Path $PSScriptRoot $file) -Destination $target
            if ((Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash -ne $manifest.$file) {
                throw "写入后的 $file 校验失败，请检查磁盘或重新获取安装包。"
            }
        }
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'Uninstall.ps1') -Destination $folder
        $desktopFiles = 'TunnelLatch.exe','tlprobe.exe'
        if ($SetupVersion) {
            foreach ($name in 'Uninstall.exe','THIRD_PARTY.txt') {
                Copy-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Destination $folder
                $desktopFiles += $name
            }
        }
        Set-DesktopAccess $folder $desktopFiles
        Set-Content -LiteralPath (Join-Path $folder 'policy.toml') -Encoding ASCII -Value @(
            'version = 1', 'enabled = false', 'apps = []'
        )
        foreach ($item in @(Get-Item -LiteralPath $folder,$logDir -Force) + @(Get-ChildItem -LiteralPath $folder -File -Force)) {
            if (!(Test-ProtectedAcl (Get-Acl -LiteralPath $item.FullName) -Contents)) {
                throw "普通用户可修改 $($item.FullName)，请使用受保护的安装目录。"
            }
        }
        $ui = Join-Path $folder 'TunnelLatch.exe'
        if ($SetupVersion) {
            # Register before the service. If rollback cannot remove the service,
            # the uninstaller stays available in Windows Settings.
            Add-Undo '卸载登记项' { if (Test-Path -LiteralPath $arp) { Remove-Item -LiteralPath $arp } }
            New-Item -Path $arp | Out-Null
            Set-ItemProperty -LiteralPath $arp -Name DisplayName -Value 'TunnelLatch (Standard)'
            Set-ItemProperty -LiteralPath $arp -Name DisplayVersion -Value $SetupVersion
            Set-ItemProperty -LiteralPath $arp -Name DisplayIcon -Value $ui
            Set-ItemProperty -LiteralPath $arp -Name InstallLocation -Value $location
            Set-ItemProperty -LiteralPath $arp -Name RuntimeDirectory -Value $folder
            Set-ItemProperty -LiteralPath $arp -Name UninstallString -Value ('"' + (Join-Path $folder 'Uninstall.exe') + '"')
            Set-ItemProperty -LiteralPath $arp -Name NoModify -Value 1 -Type DWord
            Set-ItemProperty -LiteralPath $arp -Name NoRepair -Value 1 -Type DWord
        }
        $image = '"' + (Join-Path $folder 'tlservice.exe') + '"'
        Add-Undo '服务' -Required {
            $service = Get-Service -Name TunnelLatch -ErrorAction SilentlyContinue
            if ($service) { Stop-TunnelService }
            # A fresh, disabled policy creates no persistent rules. Keep recovery
            # tools if unexpected policy is present instead of erasing it.
            & $ctl check-clean
            if ($LASTEXITCODE) { throw '无法确认网络过滤策略已清理。' }
            if ($repair) {
                # Recovery settings may remain. They have no effect on a service
                # whose executable is missing.
                Set-TunnelLatchImage $oldService.PathName $oldService.DisplayName
                Set-Service -Name TunnelLatch -StartupType Automatic
            } elseif ($service) {
                & $sc delete TunnelLatch
                # Not installed, or already marked for deletion.
                if ($LASTEXITCODE -notin 0,1060,1072) { throw '无法删除服务，请检查系统服务状态。' }
            }
        }
        if ($repair) {
            Write-Output 'Repairing orphaned TunnelLatch (PoC) registration.'
            Set-TunnelLatchImage $image 'TunnelLatch'
        } else {
            New-Service -Name TunnelLatch -BinaryPathName $image -DisplayName 'TunnelLatch' -StartupType Automatic -DependsOn 'BFE' | Out-Null
        }
        if ((Get-ItemPropertyValue -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\TunnelLatch' -Name ImagePath) -ne $image) {
            throw '注册后的服务路径异常，已停止安装。'
        }
        Start-Service -Name TunnelLatch
        & (Join-Path $folder 'tlctl.exe') status
        if ($LASTEXITCODE -ne 0) { throw '服务启动后未通过状态检查，请检查 BFE 服务和系统事件日志。' }
        # Only after a good start, so a broken install is not restarted by SCM.
        Set-ServiceRecovery
        Add-Undo '开始菜单快捷方式' {
            if ($oldLink) { [IO.File]::WriteAllBytes($link, $oldLink) }
            elseif (Test-Path -LiteralPath $link) { Remove-Item -LiteralPath $link }
        }
        Save-Shortcut $folder
        if ($SetupVersion -and $location -ne $folder) {
            New-InstallJunction $location $folder -ReplaceEmpty:$replaceEmpty
            Add-Undo '目录联接' {
                Remove-InstallJunction $location $folder
                if ($replaceEmpty -and !(Test-Path -LiteralPath $location)) {
                    New-Item -ItemType Directory -Path $location | Out-Null
                }
            }
        }
        Add-Content -LiteralPath $installLog -Encoding UTF8 -Value "$(Get-Date -Format o) Service started. Registering login task."
        Register-LoginTask $folder ([bool]$AutoStart) ([bool]$oldTask)
    } catch {
        $failure = $_
        $problems = @(Invoke-Rollback $undo)
        if ($problems) {
            throw "安装失败，回滚未完成。请检查 $folder，并在 Windows 设置中卸载后重试。原因：$failure。回滚详情：$($problems -join '；')"
        }
        throw "安装过程中发生错误，已撤销本次更改。请检查目录权限和文件占用后重试。原因：$failure"
    }

    # Task registration commits the install. A UI launch failure is non-fatal.
    Add-Content -LiteralPath $installLog -Encoding UTF8 -ErrorAction SilentlyContinue -Value "$(Get-Date -Format o) Installation complete."
    Write-Output "Installed with protection disabled in $folder"
    if ($Launch) {
        try { Start-Process -FilePath $ui -WorkingDirectory $folder }
        catch { Write-Warning "Open TunnelLatch from the Start menu. $_" }
    }
} catch {
    # nsExec's OEM output cannot represent Chinese on every system. Pass
    # one UTF-16 line to the wizard independently of the console code page.
    if ($ErrorFile) {
        $reason = $_.Exception.Message -replace '[\r\n]+', ' '
        if ($reason -notmatch '[一-龥]') {
            $reason = "请检查安装目录、文件占用和管理员权限后重试。系统错误：$reason"
        }
        $report = [IO.File]::Open($ErrorFile, 'CreateNew', 'Write', 'None')
        try {
            $bytes = [Text.Encoding]::Unicode.GetBytes($reason)
            $report.Write($bytes, 0, $bytes.Length)
        } finally { $report.Dispose() }
    }
    throw
} finally {
    if ($setupLock) { $setupLock.Dispose() }
}
