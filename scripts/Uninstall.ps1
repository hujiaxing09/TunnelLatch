#Requires -Version 5.1
#Requires -RunAsAdministrator
# Every step can be repeated. A failed run keeps the recovery tools, this script
# and the entry in Windows Settings until everything else has been removed.
[CmdletBinding()]
param([switch] $RemoveProtection, [string] $InstallDir, [string] $ErrorFile)
$ErrorActionPreference = 'Stop'
if (!$RemoveProtection) { throw 'This removes the persistent deny rules and local policy. Specify -RemoveProtection to continue.' }
if (-not [Environment]::Is64BitProcess) { throw 'Use 64-bit PowerShell.' }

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

function Remove-InstallFile([string] $Path) {
    # Virus scanners and exiting processes hold files for a moment.
    for ($i = 1; Test-Path -LiteralPath $Path -PathType Leaf; $i++) {
        try { Remove-Item -LiteralPath $Path -Force -ErrorAction Stop }
        catch {
            if ($i -ge 10) { throw }
            Start-Sleep -Milliseconds 300
        }
    }
}

function Remove-InstallJunction([string] $Path, [string] $Target) {
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if ($item.LinkType -eq 'Junction' -and @($item.Target)[0] -eq $Target) {
        [IO.Directory]::Delete($Path, $false)
    }
}

$failures = [Collections.Generic.List[string]]::new()
function Invoke-Step([string] $StepName, [scriptblock] $StepAction) {
    try { & $StepAction } catch { $failures.Add("${StepName}: $_") }
}

# Get-ItemPropertyValue ignores -ErrorAction for a missing value in 5.1.
function Get-RegistryValue([string] $Key, [string] $ValueName) {
    $item = Get-ItemProperty -LiteralPath $Key -ErrorAction SilentlyContinue
    if ($item) { $item.$ValueName }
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
    $arp = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\TunnelLatch'
    $serviceKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\TunnelLatch'
    $location = Get-RegistryValue $arp InstallLocation
    $registered = Get-RegistryValue $arp RuntimeDirectory
    if (!$registered) { $registered = $location }
    if (!$InstallDir) {
        $image = Get-RegistryValue $serviceKey ImagePath
        $InstallDir = if ($registered) { $registered }
            elseif ($image -match '^"([a-z]:\\.+)\\tlservice\.exe"$') { $Matches[1] }
            else { Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'TunnelLatch' }
    }
    $folder = [IO.Path]::GetFullPath($InstallDir).TrimEnd('\')
    if (($registered -and $registered -ne $folder) -or $folder -notmatch '^[a-z]:\\.') {
        throw '卸载目录与安装记录不符，请从 Windows 设置中启动卸载程序。'
    }
    $dir = Get-Item -LiteralPath $folder -Force -ErrorAction SilentlyContinue
    if ($dir -and (-not $dir.PSIsContainer -or ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint))) {
        throw '安装路径异常，请检查目录是否被替换或改成了链接。'
    }
    $ui = Join-Path $folder 'TunnelLatch.exe'
    if ((Test-Path -LiteralPath $ui -PathType Leaf) -and
        (Get-Process -Name TunnelLatch -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $ui })) {
        # Ask an open interface to quit, then give it a moment.
        try { Start-Process -FilePath $ui -ArgumentList '--quit' -Wait } catch { Write-Warning "$_" }
        Start-Sleep -Seconds 1
    }
    if (Get-Process -Name TunnelLatch,tlprobe -ErrorAction SilentlyContinue | Where-Object { $_.Path -in $ui,(Join-Path $folder 'tlprobe.exe') }) {
        throw '请从托盘退出 TunnelLatch 并关闭 tlprobe 后重新卸载。'
    }
    if (Test-Path -LiteralPath (Join-Path $folder 'driver-build.json')) {
        throw '请使用旧版自带的卸载程序。'
    }
    $service = Get-Service -Name TunnelLatch -ErrorAction SilentlyContinue
    if ($service) {
        $service.Dispose()
        $expected = '"' + (Join-Path $folder 'tlservice.exe') + '"'
        if ((Get-RegistryValue $serviceKey ImagePath) -ne $expected) { throw '服务路径与安装记录不符，已停止卸载。' }
    }
    # Written once the rules and the service are gone. Only then may a retry
    # continue without the recovery tools. A release package can replace them.
    $state = Join-Path $folder 'uninstall.state'
    # An interrupted update can leave them in one of its own folders.
    $staged = 'setup-old','setup-new','setup-done' | ForEach-Object { Join-Path $folder $_ }
    $tools = @($folder, $PSScriptRoot) + $staged | Where-Object {
        (Test-Path -LiteralPath (Join-Path $_ 'tlrecover.exe') -PathType Leaf) -and
        (Test-Path -LiteralPath (Join-Path $_ 'tlctl.exe') -PathType Leaf)
    } | Select-Object -First 1
    if (!$tools -and ($service -or !(Test-Path -LiteralPath $state -PathType Leaf))) {
        throw '恢复工具缺失，请解压发行包并运行其中的 Uninstall.cmd。'
    }

    try {
        if ($service) { Stop-TunnelService }
        if ($tools) {
            & (Join-Path $tools 'tlrecover.exe') cleanup --confirm
            if ($LASTEXITCODE -ne 0) { throw '清理网络规则失败，已停止服务并保留恢复工具和配置，请检查权限后重试。' }
            & (Join-Path $tools 'tlctl.exe') check-clean
            if ($LASTEXITCODE -ne 0) { throw '无法确认网络过滤规则已经清理，已保留文件，请检查系统服务后重试。' }
        }
    } catch {
        # The rules may still be active. Let the service manage them after a reboot.
        if ($service) { Set-Service -Name TunnelLatch -StartupType Automatic -ErrorAction Continue }
        throw
    }
    if ($service) {
        & "$env:SystemRoot\System32\sc.exe" delete TunnelLatch
        # Not installed, or already marked for deletion by an earlier attempt.
        if ($LASTEXITCODE -notin 0,1060,1072) { throw '删除服务失败，已保留文件，请确认有管理员权限后重试。' }
    }
    if ($dir) { Set-Content -LiteralPath $state -Encoding ASCII -Value 'rules and service removed' }

    foreach ($name in 'TunnelLatch.exe','THIRD_PARTY.txt','tlservice.exe','tlprobe.exe','policy.tmp','worker.lock','policy.toml') {
        Invoke-Step $name { Remove-InstallFile (Join-Path $folder $name) }
    }
    if ($tools -and $tools -ne $folder) {
        Invoke-Step 'Recovery lock' { Remove-InstallFile (Join-Path $tools 'worker.lock') }
    }
    $logDir = Join-Path $folder 'log'
    if ((Test-Path -LiteralPath $logDir -PathType Container) -and
        !((Get-Item -LiteralPath $logDir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        Invoke-Step 'Logs' {
            foreach ($name in 'install.log','events.log','previous.log','ui.log','ui-previous.log') {
                Remove-InstallFile (Join-Path $logDir $name)
            }
            if (!(Get-ChildItem -LiteralPath $logDir -Force)) { [IO.Directory]::Delete($logDir, $false) }
        }
    }
    Invoke-Step 'Startup task' {
        $task = Get-ScheduledTask -TaskName 'TunnelLatch UI' -TaskPath '\' -ErrorAction SilentlyContinue
        if ($task -and $task.Actions.Execute -eq $ui) { $task | Unregister-ScheduledTask -Confirm:$false }
    }
    Invoke-Step 'Start menu shortcut' {
        $link = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'TunnelLatch.lnk'
        if ((Test-Path -LiteralPath $link) -and ((New-Object -ComObject WScript.Shell).CreateShortcut($link).TargetPath -eq $ui)) {
            Remove-Item -LiteralPath $link
        }
    }
    Invoke-Step 'Preferences' {
        $prefs = 'HKCU:\Software\TunnelLatch'
        if (Test-Path -LiteralPath $prefs) {
            Remove-ItemProperty -LiteralPath $prefs -Name Dark,Motion,Tray,CloseToTray -ErrorAction SilentlyContinue
            $key = Get-Item -LiteralPath $prefs
            if (!$key.ValueCount -and !$key.SubKeyCount) { Remove-Item -LiteralPath $prefs }
        }
    }
    if ($location -and $location -ne $folder) {
        Invoke-Step 'Folder junction' { Remove-InstallJunction $location $folder }
    }
    if ($failures.Count) {
        throw "已移除保护规则和服务，仍有项目未清理。已保留恢复工具，请再次卸载。 $($failures -join '; ')"
    }

    # Last stage. Settings and Uninstall.ps1 outlive Uninstall.exe, so any failure
    # above this point still leaves a working way to retry.
    foreach ($path in $staged) { if ([IO.Directory]::Exists($path)) { [IO.Directory]::Delete($path, $true) } }
    foreach ($name in 'tlctl.exe','tlrecover.exe','Uninstall.exe') { Remove-InstallFile (Join-Path $folder $name) }
    if (Test-Path -LiteralPath $arp) { Remove-Item -LiteralPath $arp }
    try {
        foreach ($name in 'uninstall.state','Uninstall.ps1') { Remove-InstallFile (Join-Path $folder $name) }
        if ([IO.Directory]::Exists($folder)) {
            if (Get-ChildItem -LiteralPath $folder -Force) {
                Write-Warning "Unrecognized files retained in $folder"
            } else {
                [IO.Directory]::Delete($folder, $false)
            }
        }
    } catch {
        Write-Warning "TunnelLatch is removed. Delete the remaining folder manually: $folder. $_"
    }
    Write-Output 'TunnelLatch removed.'
} catch {
    # nsExec's OEM output cannot represent Chinese on every system. Pass
    # one UTF-16 line to the wizard independently of the console code page.
    if ($ErrorFile) {
        $reason = $_.Exception.Message -replace '[\r\n]+', ' '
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
