#Requires -Version 5.1
[CmdletBinding()]
param([switch] $Launch, [switch] $AutoStart, [string] $SetupVersion, [string] $InstallDir, [switch] $CheckOnly)
$ErrorActionPreference = 'Stop'
if (-not [Environment]::Is64BitProcess) { throw 'Use 64-bit PowerShell.' }
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
$elevated = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (!$CheckOnly -and !$elevated) {
    throw 'Installation requires an elevated administrator session.'
}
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
    if (Test-Path -LiteralPath $Path) { throw "Folder appeared during setup: $Path" }
    if ($PSVersionTable.PSVersion.Major -ge 6) {
        $null = [IO.FileSystemAclExtensions]::CreateDirectory($acl, $Path)
    } else {
        $null = [IO.Directory]::CreateDirectory($Path, $acl)
    }
    # CreateDirectory also succeeds for a folder created by someone else.
    $item = Get-Item -LiteralPath $Path -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        !(Test-ProtectedAcl (Get-Acl -LiteralPath $Path) -Contents) -or (Get-ChildItem -LiteralPath $Path -Force)) {
        throw "Cannot protect the installation folder: $Path"
    }
}

# The topmost parent that a standard process can replace, if there is one.
function Get-WeakParent([string] $Path) {
    $weak = $null
    for ($dir = [IO.DirectoryInfo]::new($Path); $dir; $dir = $dir.Parent) {
        if ($dir.Exists -and ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Choose a location without junctions or symbolic links: $dir"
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
        throw 'Choose a dedicated local installation folder (up to 215 characters).'
    }
    $full = [IO.Path]::GetFullPath($Path).TrimEnd('\')
    $drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($full))
    if ($drive.DriveType -ne 'Fixed' -or $drive.DriveFormat -notin 'NTFS','ReFS') {
        throw 'The service needs a fixed local NTFS or ReFS volume.'
    }
    $weak = Get-WeakParent $full
    if ((Test-Path -LiteralPath $full) -and
        (!(Test-Path -LiteralPath $full -PathType Container) -or (Get-ChildItem -LiteralPath $full -Force))) {
        throw "The destination is not empty. Choose a new folder: $full"
    }
    if (!$weak) { return $full }

    # Never let SCM, the login task or the uninstaller execute through a
    # user-replaceable parent. Publish a directory junction for access only.
    $safe = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'TunnelLatch'
    if ($full -eq $safe -or $drive.Name -ne [IO.Path]::GetPathRoot($safe) -or
        [IO.Directory]::Exists($full) -or ![IO.Directory]::Exists([IO.Path]::GetDirectoryName($full))) {
        throw "Standard processes can replace $weak. Choose a protected folder or a new path in an existing system drive folder: $full"
    }
    return Get-InstallFolder $safe
}

function New-InstallJunction([string] $Path, [string] $Target) {
    # Build the junction in a trusted directory, then rename without replacing
    # any destination that appeared since the preflight.
    $temp = Join-Path ([IO.Path]::GetDirectoryName($Target)) ('TunnelLatch-' + [guid]::NewGuid())
    New-Item -ItemType Junction -Path $temp -Target $Target | Out-Null
    try {
        [IO.Directory]::Move($temp, $Path)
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
    if ($LASTEXITCODE) { throw 'Cannot configure service recovery.' }
    & $sc failureflag TunnelLatch 1 | Out-Host
    if ($LASTEXITCODE) { throw 'Cannot configure service recovery for reported errors.' }
    $key = 'HKLM:\SYSTEM\CurrentControlSet\Services\TunnelLatch'
    if ((Get-ItemPropertyValue -LiteralPath $key -Name FailureActionsOnNonCrashFailures) -ne 1 -or
        !(Get-ItemPropertyValue -LiteralPath $key -Name FailureActions)) {
        throw 'Service recovery settings were not saved.'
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

# Decide whether an installation can be updated in place. Anything unexpected
# is refused before the first change.
function Get-UpdateFolder($Entry, [string] $ImagePath, [string] $Version) {
    $path = if ($Entry.RuntimeDirectory) { $Entry.RuntimeDirectory } else { $Entry.InstallLocation }
    $installed = $null
    if ($path -notmatch '^[a-z]:\\[^\\]' -or ![version]::TryParse($Entry.DisplayVersion, [ref]$installed)) {
        throw 'The existing installation is not registered correctly. Uninstall it first.'
    }
    if ($installed -gt [version]$Version) {
        throw "A newer version is installed: $installed. Uninstall it before installing $Version."
    }
    $path = [IO.Path]::GetFullPath($path).TrimEnd('\')
    if ($ImagePath -ne ('"' + (Join-Path $path 'tlservice.exe') + '"')) {
        throw 'The registered service does not belong to this installation. Uninstall it first.'
    }
    foreach ($name in 'uninstall.state','driver-build.json') {
        if (Test-Path -LiteralPath (Join-Path $path $name)) {
            throw "The existing installation cannot be updated ($name). Finish uninstalling it first."
        }
    }
    if (!(Test-Path -LiteralPath (Join-Path $path 'policy.toml') -PathType Leaf)) {
        throw 'The configuration file is missing. Uninstall the existing version first.'
    }
    $weak = Get-WeakParent $path
    if ($weak) { throw "Standard processes can replace $weak. Uninstall the existing version first." }
    # Do not carry over a configuration that another process could have changed.
    foreach ($item in $path,(Join-Path $path 'policy.toml')) {
        if (!(Test-ProtectedAcl (Get-Acl -LiteralPath $item) -Contents)) {
            throw "Standard processes can modify $item. Back up the configuration and uninstall the existing version first."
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
    if (& $running) { throw 'Close TunnelLatch and tlprobe, then run setup again.' }
}

function Set-DesktopAccess([string] $Path, [string[]] $Names) {
    foreach ($name in $Names) {
        & "$env:SystemRoot\System32\icacls.exe" (Join-Path $Path $name) /grant:r '*S-1-5-32-545:RX' | Out-Host
        if ($LASTEXITCODE) { throw "Cannot set read/execute permission on $name" }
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
    if ($change.ReturnValue -ne 0) { throw "Service update failed: $($change.ReturnValue)" }
}

$defaultDir = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'TunnelLatch'
if (!$InstallDir) { $InstallDir = $defaultDir }
$arp = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\TunnelLatch'
$serviceKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\TunnelLatch'
# The setup program updates an installation of its own in place. The folder
# that was chosen for the first installation stays in use.
$entry = if ($SetupVersion) { Get-ItemProperty -LiteralPath $arp -ErrorAction SilentlyContinue }
if ($entry) {
    $service = Get-ItemProperty -LiteralPath $serviceKey -ErrorAction SilentlyContinue
    $folder = Get-UpdateFolder $entry $service.ImagePath $SetupVersion
    $location = $entry.InstallLocation
} else {
    $folder = Get-InstallFolder $InstallDir
    $location = [IO.Path]::GetFullPath($InstallDir).TrimEnd('\')
}
if ($folder -ne $location -and !$SetupVersion -and !$CheckOnly) {
    throw 'Use the setup EXE for a shared parent directory, or choose a protected location.'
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
        throw 'Unexpected Start menu shortcut. Inspect TunnelLatch.lnk before retrying.'
    }
    $oldLink = [IO.File]::ReadAllBytes($link)
}
$repair = Test-OrphanedPoc $oldService $oldTask $oldTarget $defaultDir
if (!$entry -and ((Test-Path -LiteralPath $arp) -or (!$repair -and ($oldService -or $oldTask -or $oldLink)))) {
    throw 'Existing TunnelLatch service, startup task or shortcut detected. Uninstall the previous version first.'
}
$sys = Join-Path $env:SystemRoot 'System32\drivers\TunnelLatchTree.sys'
if ((Test-Path -LiteralPath $sys) -or (Test-Path -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\TunnelLatchTree')) {
    throw 'Existing TunnelLatchTree driver detected. Inspect the previous installation.'
}
if ([Environment]::OSVersion.Version.Build -lt 19041) { throw 'Windows 10 build 19041 or later required.' }
$manifest = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'binaries.json') -Raw | ConvertFrom-Json
$files = 'TunnelLatch.exe','tlservice.exe','tlctl.exe','tlrecover.exe','tlprobe.exe'
foreach ($file in $files) {
    $hash = (Get-FileHash -LiteralPath (Join-Path $PSScriptRoot $file) -Algorithm SHA256).Hash
    if ($manifest.$file -ne $hash) { throw "Binary hash mismatch for $file" }
}
$ctl = Join-Path $PSScriptRoot 'tlctl.exe'
if ($elevated) {
    & $ctl doctor
    if ($LASTEXITCODE -ne 0) { throw 'BFE preflight failed.' }
} else {
    Write-Warning 'Read-only check: BFE layer access requires elevation. Setup will verify it before making changes.'
}
if ($entry) {
    if ($CheckOnly) {
        Write-Output "Package, path and permission checks passed. Update $($entry.DisplayVersion) to $SetupVersion in $folder. No changes made."
        return
    }
} else {
    & $ctl check-clean
    if ($LASTEXITCODE -ne 0) { throw 'Existing WFP policy or missing permission. No changes made.' }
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
    $from = $entry.DisplayVersion
    $new = Join-Path $folder 'setup-new'
    $old = Join-Path $folder 'setup-old'
    $done = Join-Path $folder 'setup-done'
    $package = $files + @('Uninstall.ps1','Uninstall.exe','THIRD_PARTY.txt')
    $installLog = Join-Path $logDir 'install.log'
    # An earlier update that lost power leaves the previous files in setup-old.
    # They are put back first, so there is always one complete version to return to.
    # The configuration belongs to the current run only and is never older.
    function Restore-PreviousFiles([switch] $Configuration) {
        if (![IO.Directory]::Exists($old)) { return }
        foreach ($name in $package + $(if ($Configuration) { 'policy.toml' })) {
            if (!$name) { continue }
            $saved = Join-Path $old $name
            if (Test-Path -LiteralPath $saved -PathType Leaf) {
                Remove-InstallFile (Join-Path $folder $name)
                Move-InstallFile $saved (Join-Path $folder $name)
            }
        }
        [IO.Directory]::Delete($old, $true)
    }
    try {
        if (!(Test-Path -LiteralPath $logDir)) { New-Item -ItemType Directory -Path $logDir | Out-Null }
        Add-Content -LiteralPath $installLog -Encoding UTF8 -Value "$(Get-Date -Format o) Update $from to $SetupVersion in $folder."
        # Prepare and verify everything while the installed version still runs.
        foreach ($path in $new,$done) { if ([IO.Directory]::Exists($path)) { [IO.Directory]::Delete($path, $true) } }
        Add-Undo 'Prepared files' { if ([IO.Directory]::Exists($new)) { [IO.Directory]::Delete($new, $true) } }
        New-ProtectedFolder $new
        foreach ($name in $package) {
            Copy-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Destination $new
            if ($name -in $files -and
                (Get-FileHash -LiteralPath (Join-Path $new $name) -Algorithm SHA256).Hash -ne $manifest.$name) {
                throw "Prepared file mismatch for $name"
            }
        }
        Set-DesktopAccess $new 'TunnelLatch.exe','tlprobe.exe','Uninstall.exe','THIRD_PARTY.txt'
        foreach ($item in @(Get-Item -LiteralPath $new -Force) + @(Get-ChildItem -LiteralPath $new -File -Force)) {
            if (!(Test-ProtectedAcl (Get-Acl -LiteralPath $item.FullName) -Contents)) {
                throw "Standard processes can modify $($item.FullName)"
            }
        }
        Stop-Interface $folder (Join-Path $new 'TunnelLatch.exe')
        # The persistent deny rules stay in place while the service is stopped.
        # Listed programs are offline for that time, never unprotected.
        Add-Undo 'Previous version' -Required {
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
        Restore-PreviousFiles
        New-ProtectedFolder $old
        Copy-Item -LiteralPath (Join-Path $folder 'policy.toml') -Destination $old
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
        if ($LASTEXITCODE -ne 0) { throw 'Service status check failed.' }
        Set-ServiceRecovery
        Add-Undo 'Registered version' { Set-ItemProperty -LiteralPath $arp -Name DisplayVersion -Value $from }
        Set-ItemProperty -LiteralPath $arp -Name DisplayVersion -Value $SetupVersion
        # One rename commits the update. Leftovers can no longer be restored.
        Move-InstallFile $old $done
    } catch {
        $failure = $_
        $problems = @(Invoke-Rollback $undo)
        Add-Content -LiteralPath $installLog -Encoding UTF8 -ErrorAction SilentlyContinue -Value "$(Get-Date -Format o) Update failed: $failure $($problems -join '; ')"
        if ($problems) {
            throw "Update failed: $failure Version $from was not restored completely: $($problems -join '; ') Run this setup again."
        }
        throw "Update failed: $failure Version $from was restored and the configuration is unchanged."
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
        Add-Undo 'Selected folder' {
            New-Item -ItemType Directory -Path $folder | Out-Null
            Set-Acl -LiteralPath $folder -AclObject $oldAcl
        }
    }
    $missing = @()
    for ($dir = [IO.DirectoryInfo]::new($folder); $dir -and !$dir.Exists; $dir = $dir.Parent) {
        $missing = @($dir.FullName) + $missing
    }
    $created = [Collections.Generic.Stack[string]]::new()
    Add-Undo 'Installation folder' {
        while ($created.Count) { [IO.Directory]::Delete($created.Peek(), $false); $null = $created.Pop() }
    }
    foreach ($path in $missing) {
        New-ProtectedFolder $path
        $created.Push($path)
    }
    # Recheck every ancestor and the empty destination after creating them.
    if ((Get-InstallFolder $folder) -ne $folder) { throw 'Parent permissions changed during setup.' }
    Add-Undo 'Installed files' {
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
            throw "Installed file mismatch for $file"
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
            throw "Standard processes can modify $($item.FullName)"
        }
    }
    $ui = Join-Path $folder 'TunnelLatch.exe'
    if ($SetupVersion) {
        # Register before the service. If rollback cannot remove the service,
        # the uninstaller stays available in Windows Settings.
        Add-Undo 'Uninstall entry' { if (Test-Path -LiteralPath $arp) { Remove-Item -LiteralPath $arp } }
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
    Add-Undo 'Service' -Required {
        $service = Get-Service -Name TunnelLatch -ErrorAction SilentlyContinue
        if ($service) { Stop-TunnelService }
        # A fresh, disabled policy creates no persistent rules. Keep recovery
        # tools if unexpected policy is present instead of erasing it.
        & $ctl check-clean
        if ($LASTEXITCODE) { throw 'Cannot verify clean WFP state.' }
        if ($repair) {
            # Recovery settings may remain. They have no effect on a service
            # whose executable is missing.
            Set-TunnelLatchImage $oldService.PathName $oldService.DisplayName
            Set-Service -Name TunnelLatch -StartupType Automatic
        } elseif ($service) {
            & $sc delete TunnelLatch
            # Not installed, or already marked for deletion.
            if ($LASTEXITCODE -notin 0,1060,1072) { throw 'Service removal failed.' }
        }
    }
    if ($repair) {
        Write-Output 'Repairing orphaned TunnelLatch (PoC) registration.'
        Set-TunnelLatchImage $image 'TunnelLatch'
    } else {
        New-Service -Name TunnelLatch -BinaryPathName $image -DisplayName 'TunnelLatch' -StartupType Automatic -DependsOn 'BFE' | Out-Null
    }
    if ((Get-ItemPropertyValue -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\TunnelLatch' -Name ImagePath) -ne $image) {
        throw 'Unexpected registered service path.'
    }
    Start-Service -Name TunnelLatch
    & (Join-Path $folder 'tlctl.exe') status
    if ($LASTEXITCODE -ne 0) { throw 'Service status check failed.' }
    # Only after a good start, so a broken install is not restarted by SCM.
    Set-ServiceRecovery
    Add-Undo 'Start menu shortcut' {
        if ($oldLink) { [IO.File]::WriteAllBytes($link, $oldLink) }
        elseif (Test-Path -LiteralPath $link) { Remove-Item -LiteralPath $link }
    }
    Save-Shortcut $folder
    if ($SetupVersion -and $location -ne $folder) {
        New-InstallJunction $location $folder
        Add-Undo 'Folder junction' { Remove-InstallJunction $location $folder }
    }
    Add-Content -LiteralPath $installLog -Encoding UTF8 -Value "$(Get-Date -Format o) Service started. Registering login task."
    Register-LoginTask $folder ([bool]$AutoStart) ([bool]$oldTask)
} catch {
    $failure = $_
    $problems = @(Invoke-Rollback $undo)
    if ($problems) {
        throw "Install failed: $failure Rollback incomplete: $($problems -join '; ') Inspect $folder, then run the uninstaller before retrying."
    }
    throw $failure
}

# Task registration commits the install. A UI launch failure is non-fatal.
Add-Content -LiteralPath $installLog -Encoding UTF8 -ErrorAction SilentlyContinue -Value "$(Get-Date -Format o) Installation complete."
Write-Output "Installed with protection disabled in $folder"
if ($Launch) {
    try { Start-Process -FilePath $ui -WorkingDirectory $folder }
    catch { Write-Warning "Open TunnelLatch from the Start menu. $_" }
}
