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
function Test-InstallParent([IO.DirectoryInfo] $Parent) {
    # A service executable must not be replaceable by renaming its parent.
    $sid = [Security.Principal.SecurityIdentifier]
    $trusted = 'S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464',
        [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $acl = Get-Acl -LiteralPath $Parent.FullName
    $unsafeRights = [Security.AccessControl.FileSystemRights]'Delete,DeleteSubdirectoriesAndFiles,ChangePermissions,TakeOwnership'
    if ($acl.GetOwner($sid).Value -notin $trusted) {
        return $false
    }
    foreach ($rule in $acl.GetAccessRules($true, $true, $sid)) {
        if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin $trusted -and
            !($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -and
            ($rule.FileSystemRights -band $unsafeRights)) {
            return $false
        }
    }
    return $true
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
    $dir = [IO.DirectoryInfo]::new($full)
    $trusted = $true
    while ($dir) {
        if ($dir.Exists -and ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Choose a location without junctions or symbolic links: $dir"
        }
        if ($dir.Exists -and $dir.FullName -ne $full) {
            if (!(Test-InstallParent $dir)) { $trusted = $false }
            if ($dir.FullName -eq [Environment]::GetFolderPath('ProgramFiles')) { break }
        }
        $dir = $dir.Parent
    }
    if ((Test-Path -LiteralPath $full) -and
        (!(Test-Path -LiteralPath $full -PathType Container) -or (Get-ChildItem -LiteralPath $full -Force))) {
        throw "The destination is not empty. Choose a new folder: $full"
    }
    if ($trusted) { return $full }

    # Never let SCM, the login task or the uninstaller execute through a
    # user-replaceable parent. Publish a directory junction for access only.
    $safe = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'TunnelLatch'
    if ($full -eq $safe -or $drive.Name -ne [IO.Path]::GetPathRoot($safe) -or
        [IO.Directory]::Exists($full) -or ![IO.Directory]::Exists([IO.Path]::GetDirectoryName($full))) {
        throw "Choose a protected folder or a new path in an existing system drive folder: $full"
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

function Set-TunnelLatchImage([string] $ImagePath, [string] $DisplayName) {
    $change = Invoke-CimMethod -InputObject $oldService -MethodName Change -Arguments @{
        PathName = $ImagePath
        DisplayName = $DisplayName
    }
    if ($change.ReturnValue -ne 0) { throw "Service update failed: $($change.ReturnValue)" }
}

$defaultDir = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'TunnelLatch'
if (!$InstallDir) { $InstallDir = $defaultDir }
$folder = Get-InstallFolder $InstallDir
$location = [IO.Path]::GetFullPath($InstallDir).TrimEnd('\')
if ($folder -ne $location -and !$SetupVersion -and !$CheckOnly) {
    throw 'Use the setup EXE for a shared parent directory, or choose a protected location.'
}
$logDir = Join-Path $folder 'log'
$link = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'TunnelLatch.lnk'
$arp = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\TunnelLatch'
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
if ((Test-Path -LiteralPath $arp) -or (!$repair -and ($oldService -or $oldTask -or $oldLink))) {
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
& $ctl check-clean
if ($LASTEXITCODE -ne 0) { throw 'Existing WFP policy or missing permission. No changes made.' }
if ($CheckOnly) {
    Write-Output "Package, path and policy checks passed. Location: $location. Runtime: $folder. Repair orphaned PoC: $repair. No changes made."
    return
}

$sc = "$env:SystemRoot\System32\sc.exe"
$undo = [Collections.Generic.Stack[scriptblock]]::new()
try {
    if (Test-Path -LiteralPath $folder) {
        $oldAcl = Get-Acl -LiteralPath $folder
        $undo.Push({ Set-Acl -LiteralPath $folder -AclObject $oldAcl })
    } else {
        New-Item -ItemType Directory -Path $folder -ErrorAction Stop | Out-Null
        $undo.Push({ [IO.Directory]::Delete($folder, $false) })
    }
    # Recheck newly created ancestors and the empty destination before locking it down.
    if ((Get-InstallFolder $folder) -ne $folder) { throw 'Parent permissions changed during setup.' }
    # Replace explicit write grants too, including on a selected empty folder.
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetSecurityDescriptorSddlForm('O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200a9;;;BU)')
    Set-Acl -LiteralPath $folder -AclObject $acl
    if (Get-ChildItem -LiteralPath $folder -Force) { throw 'Destination changed during installation.' }
    New-Item -ItemType Directory -Path $logDir | Out-Null
    $undo.Push({
        foreach ($name in ($files + @('Uninstall.ps1','Uninstall.exe','THIRD_PARTY.txt','policy.toml','worker.lock','policy.tmp'))) {
            $item = Join-Path $folder $name
            if (Test-Path -LiteralPath $item -PathType Leaf) { Remove-Item -LiteralPath $item -Force }
        }
        foreach ($name in 'install.log','events.log','previous.log','ui.log','ui-previous.log') {
            $item = Join-Path $logDir $name
            if (Test-Path -LiteralPath $item -PathType Leaf) { Remove-Item -LiteralPath $item -Force }
        }
        [IO.Directory]::Delete($logDir, $false)
    })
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
    foreach ($name in $desktopFiles) {
        & "$env:SystemRoot\System32\icacls.exe" (Join-Path $folder $name) /grant:r '*S-1-5-32-545:RX'
        if ($LASTEXITCODE) { throw "Cannot set read/execute permission on $name" }
    }
    Set-Content -LiteralPath (Join-Path $folder 'policy.toml') -Encoding ASCII -Value @(
        'version = 1', 'enabled = false', 'apps = []'
    )
    $image = '"' + (Join-Path $folder 'tlservice.exe') + '"'
    if ($repair) {
        Write-Output 'Repairing orphaned TunnelLatch (PoC) registration.'
        Set-TunnelLatchImage $image 'TunnelLatch'
    } else {
        New-Service -Name TunnelLatch -BinaryPathName $image -DisplayName 'TunnelLatch' -StartupType Automatic -DependsOn 'BFE' | Out-Null
    }
    $undo.Push({
        Stop-Service -Name TunnelLatch
        # A fresh, disabled policy creates no persistent rules. Keep recovery
        # tools if unexpected policy is present instead of erasing it.
        & $ctl check-clean
        if ($LASTEXITCODE) { throw 'Cannot verify clean WFP state.' }
        if ($repair) {
            Set-TunnelLatchImage $oldService.PathName $oldService.DisplayName
        } else {
            & $sc delete TunnelLatch
            if ($LASTEXITCODE) { throw 'Service removal failed.' }
        }
    })
    if ((Get-ItemPropertyValue -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\TunnelLatch' -Name ImagePath) -ne $image) {
        throw 'Unexpected registered service path.'
    }
    Start-Service -Name TunnelLatch
    & (Join-Path $folder 'tlctl.exe') status
    if ($LASTEXITCODE -ne 0) { throw 'Service status check failed.' }
    $ui = Join-Path $folder 'TunnelLatch.exe'
    $shortcut = (New-Object -ComObject WScript.Shell).CreateShortcut($link)
    $shortcut.TargetPath = $ui
    $shortcut.WorkingDirectory = $folder
    $undo.Push({
        if ($oldLink) { [IO.File]::WriteAllBytes($link, $oldLink) }
        elseif (Test-Path -LiteralPath $link) { Remove-Item -LiteralPath $link }
    })
    $shortcut.Save()
    if ($SetupVersion) {
        if ($location -ne $folder) {
            New-InstallJunction $location $folder
            $undo.Push({ Remove-InstallJunction $location $folder })
        }
        New-Item -Path $arp | Out-Null
        $undo.Push({ Remove-Item -LiteralPath $arp })
        Set-ItemProperty -LiteralPath $arp -Name DisplayName -Value 'TunnelLatch (Standard)'
        Set-ItemProperty -LiteralPath $arp -Name DisplayVersion -Value $SetupVersion
        Set-ItemProperty -LiteralPath $arp -Name DisplayIcon -Value $ui
        Set-ItemProperty -LiteralPath $arp -Name InstallLocation -Value $location
        Set-ItemProperty -LiteralPath $arp -Name RuntimeDirectory -Value $folder
        Set-ItemProperty -LiteralPath $arp -Name UninstallString -Value ('"' + (Join-Path $folder 'Uninstall.exe') + '"')
        Set-ItemProperty -LiteralPath $arp -Name NoModify -Value 1 -Type DWord
        Set-ItemProperty -LiteralPath $arp -Name NoRepair -Value 1 -Type DWord
    }
    $user = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    $action = New-ScheduledTaskAction -Execute $ui -Argument '--tray' -WorkingDirectory $folder
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $user
    $principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -Disable:(!$AutoStart) -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Add-Content -LiteralPath $installLog -Encoding UTF8 -Value "$(Get-Date -Format o) Service started. Registering login task."
    Register-ScheduledTask -Force:([bool]$oldTask) -TaskName 'TunnelLatch UI' -Action $action -Trigger $trigger -Principal $principal -Settings $settings | Out-Null
} catch {
    $failure = $_
    try {
        while ($undo.Count) { & ($undo.Pop()) }
    } catch {
        throw "Install failed: $failure Rollback stopped: $_ Inspect $folder and use the recovery tools before retrying."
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
