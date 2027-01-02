#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
Checks the tray icon without the interface: that closing the window ends the
process that has drawn it, that the icon, the menu and a second start load it
again as it was, that there is always exactly one process, and what this saves
in comparison with a hidden window. Uses the real service, tray icon and mouse,
creates a service, WFP rules and a task, restarts Explorer, and removes
everything at the end. Disposable machines with a signed-in desktop only.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $Binaries,
    [Parameter(Mandatory)] [switch] $Disposable
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3
if (!$Disposable) { throw 'Only for a disposable machine.' }
$home_ = "$env:ProgramFiles\TunnelLatchLightTest"
if (Test-Path -LiteralPath $home_) { throw "$home_ exists." }
$exe = "$home_\TunnelLatch.exe"
$task = 'TunnelLatch light test'
$settings = 'HKCU:\Software\TunnelLatch'
. "$PSScriptRoot\TestPackage.ps1"
. "$PSScriptRoot\Desktop.ps1"
Confirm-Free

function Set-Setting([string] $name, [int] $value) {
    if (!(Test-Path $settings)) { New-Item $settings | Out-Null }
    Set-ItemProperty $settings $name $value -Type DWord
}
function Get-Uis { Get-Process TunnelLatch -ErrorAction SilentlyContinue | Where-Object { !$_.HasExited } }
# The only process, if it has an icon and nothing of the interface.
function Find-Light {
    $all = @(Get-Uis)
    if ($all.Count -ne 1 -or (Get-Tray $all[0]) -eq [IntPtr]::Zero -or (Get-Main $all[0]) -ne [IntPtr]::Zero) { return }
    $all[0]
}
function Get-GraphicsModules($process) {
    $process.Refresh()
    $process.Modules | ForEach-Object ModuleName | Where-Object { $_ -match '^(d3d|dxgi|dxcompiler|dcomp|opengl|vulkan)' }
}
# Closes the window and waits for the process that replaces this one.
function Enter-Light([string] $what, [switch] $Quiet) {
    $old = $ui
    $closed = Test-Step { if (!$old.HasExited -and (Test-Shown $old)) { Close-Window $old } } { $old.HasExited }
    $next = $null
    if ($closed) { $null = Wait-For { $script:next = Find-Light; $script:next } 10; $next = $script:next }
    if ($next) { $script:ui = $next }
    $ok = $closed -and $next -and $next.Id -ne $old.Id
    if (!$Quiet -or !$ok) { Check $ok "$what  leaves only the icon" }
}
# Loads the interface into the process that has the icon.
function Exit-Light([string] $what, [scriptblock] $how) {
    $id = $ui.Id
    $clock = [Diagnostics.Stopwatch]::StartNew()
    Back $what $how
    Check (@(Get-Uis).Count -eq 1 -and @(Get-Uis)[0].Id -eq $id) "$what  only one process"
}
# What the process needs while nobody does anything.
function Measure-Rest([string] $what) {
    Start-Sleep 4
    $load = Get-Load 12
    $usage = Get-Usage
    $usage.Load = $load
    Write-Host ('  ----  {0}: {1}, {2:n2}% of a core' -f $what, (Show-Usage $usage), $load)
    $usage
}
function Get-Log { Get-Content "$home_\log\ui.log" -Encoding UTF8 }
function Get-Rect { $r = [TLDesktop]::Place((Get-Main $ui)); "$($r.Left) $($r.Top) $($r.Right) $($r.Bottom)" }

$next = $null
$logon = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
$restart = (Get-ItemProperty $logon).AutoRestartShell
$saved = if (Test-Path $settings) { Get-ItemProperty $settings }
try {
    Wait-Desktop
    Install-Lab
    Set-Setting CloseToTray 1
    Set-Setting LightTray 0

    Write-Host 'A hidden window, for comparison'
    Start-Ui $home_
    foreach ($y in 177, 229, 281, 125) { Open-Page $y }
    $open = Measure-Rest 'open window'
    Hide 'closed window'
    $hidden = Measure-Rest 'hidden window'
    Show-ByIcon 'click on the icon'

    Write-Host 'The setting'
    Open-Page 281
    Check (Test-Step { $r = [TLDesktop]::Place((Get-Main $ui)); [TLDesktop]::Click($r.Right - 86, $r.Top + 31 + 394, $false) } {
            (Get-ItemProperty $settings).LightTray -eq 1 }) 'a click turns it on'

    Write-Host 'Only the icon'
    # The edge of the window flashes as long as the adapter is missing.
    Set-Protection disable
    # Something else than the page that opens first.
    Open-Page 229
    [TLDesktop]::Move(5, 5)
    Start-Sleep 1
    $look = [TLDesktop]::Look((Get-Main $ui))
    $rect = Get-Rect
    $count = @(Get-Log).Count
    Enter-Light 'closed window'
    Check (!(Get-GraphicsModules $ui)) "no graphics library is loaded  $(Get-GraphicsModules $ui)"
    $light = Measure-Rest 'only the icon'
    Check ($light.Private -lt $hidden.Private / 4 -and $light.Handles -lt $hidden.Handles) 'it takes far less than a hidden window'
    Check ($light.Load -lt 2) ('it leaves the processor alone, {0:n2}% of a core' -f $light.Load)
    $null = Click-Icon $ui
    Check (Wait-For { Test-Shown $ui } 30) 'a click on the icon loads the window'
    Start-Sleep 2
    [TLDesktop]::Move(5, 5)
    Start-Sleep 1
    Check ((Get-Rect) -eq $rect) "the window is where it was  $(Get-Rect), $rect before"
    $differ = [TLDesktop]::Differ($look, [TLDesktop]::Look((Get-Main $ui)))
    Check ($differ -lt 0.03) ('it shows the same page with the same events, {0:n1}% differ' -f (100 * $differ))
    Check (@(Get-Log).Count -eq $count) 'nothing was reported again'
    Back 'click on the icon'
    Set-Protection enable

    Write-Host 'Every way back'
    Enter-Light 'closed window'
    Exit-Light 'menu entry' { Choose-Entry $ui 0 }
    Enter-Light 'closed window'
    $second = Start-Process $exe -PassThru
    Check ($second.WaitForExit(20000)) 'the second start ends'
    Exit-Light 'second start' {}

    Write-Host 'Place of the window'
    $w = Get-Main $ui
    $null = [TLDesktop]::MoveWindow($w, 60, 40, 900, 600, $true)
    Start-Sleep 1
    $rect = Get-Rect
    Enter-Light 'moved window'
    Exit-Light 'moved window' { Click-Icon $ui }
    Check ((Get-Rect) -eq $rect) "it is where it was  $(Get-Rect), $rect before"
    $null = [TLDesktop]::ShowWindow((Get-Main $ui), 3)
    Start-Sleep 1
    $large = Get-Rect
    Enter-Light 'maximized window'
    Exit-Light 'maximized window' { Click-Icon $ui }
    Check ([TLDesktop]::IsZoomed((Get-Main $ui)) -and (Get-Rect) -eq $large) "it is maximized again  $(Get-Rect), $large before"
    $w = Get-Main $ui
    $null = [TLDesktop]::ShowWindow($w, 6)
    $null = Wait-For { [TLDesktop]::IsIconic($w) }
    # The menu of the taskbar can close a minimized window.
    $null = [TLDesktop]::PostMessage($w, 0x10, [IntPtr]::Zero, [IntPtr]::Zero)
    Enter-Light 'closed while minimized'
    Exit-Light 'closed while minimized' { Click-Icon $ui }
    $w = Get-Main $ui
    Check ([TLDesktop]::IsZoomed($w)) 'it is maximized again'
    $null = [TLDesktop]::ShowWindow($w, 9)
    Start-Sleep 1
    Check ((Get-Rect) -eq $rect) "its normal place is the one before  $(Get-Rect), $rect before"

    Write-Host 'Changes while there is only the icon'
    Enter-Light 'closed window'
    Set-Protection disable
    Set-Protection enable
    $count = @(Get-Log).Count
    Exit-Light 'after the changes' { Click-Icon $ui }
    Start-Sleep 5
    Check (@(Get-Log).Count -eq $count) 'the window does not report them again'

    Write-Host 'Opened again while the process is being replaced'
    foreach ($wait in 0, 20, 40, 80, 120, 200, 400) {
        $w = Get-Main $ui
        $null = [TLDesktop]::PostMessage($w, 0x10, [IntPtr]::Zero, [IntPtr]::Zero)
        Start-Sleep -Milliseconds $wait
        $second = Start-Process $exe -PassThru
        $ended = $second.WaitForExit(20000)
        $one = Wait-For { $all = @(Get-Uis); $all.Count -eq 1 -and (Test-Shown $all[0]) } 30
        Start-Sleep 1
        $all = @(Get-Uis)
        $script:ui = $all[0]
        Check ($ended -and $one -and $all.Count -eq 1 -and (Test-Shown $ui)) "$wait ms later  one process with a window"
    }
    Back 'after all of them'

    Write-Host 'Again and again'
    $lights = @()
    $windows = @()
    $times = @()
    foreach ($round in 1..12) {
        Enter-Light "round $round" -Quiet
        Start-Sleep 1
        $lights += Get-Usage
        $clock = [Diagnostics.Stopwatch]::StartNew()
        $shown = Test-Step { if (!(Test-Shown $ui)) { Click-Icon $ui; $clock.Restart() } } { Test-Shown $ui }
        $times += $clock.ElapsedMilliseconds
        if (!$shown) { Check $false "round $round  comes back" }
        Open-Page 177
        Open-Page 125
        $windows += Get-Usage
    }
    Check (@(Get-Uis).Count -eq 1) 'only one process after 12 rounds'
    Write-Host "  ----  ms from the click to the window: $($times -join ' ')"
    Write-Host "  ----  MB private of the icon: $(($lights | ForEach-Object { '{0:n1}' -f $_.Private }) -join ' ')"
    Write-Host "  ----  MB private of the window: $(($windows | ForEach-Object { '{0:n1}' -f $_.Private }) -join ' ')"
    Check ($lights[-1].Private -lt $lights[0].Private + 1 -and $lights[-1].Handles -lt $lights[0].Handles + 15) "the icon takes no more  $(Show-Usage $lights[-1])"
    Check ($windows[-1].Private -lt $windows[0].Private + 8 -and $windows[-1].Handles -lt $windows[0].Handles + 30) "the window takes no more  $(Show-Usage $windows[-1])"

    Write-Host 'The program cannot be started again'
    $closed = @(Get-Uis)[0]
    # A running program can be renamed, as an update does.
    Move-Item -LiteralPath $exe "$home_\moved.exe"
    $count = @(Get-Log).Count
    Hide 'closed window'
    Check (Wait-For { @(Get-Log).Count -gt $count }) "the log says so  $(@(Get-Log)[-1])"
    Move-Item -LiteralPath "$home_\moved.exe" $exe
    Show-ByIcon 'click on the icon'
    Check (@(Get-Uis).Count -eq 1 -and $ui.Id -eq $closed.Id) 'it is still the same process'

    Write-Host 'Started at sign-in'
    Stop-Ui
    $action = New-ScheduledTaskAction -Execute $exe -Argument '--tray' -WorkingDirectory $home_
    $principal = New-ScheduledTaskPrincipal -UserId ([Security.Principal.WindowsIdentity]::GetCurrent().Name) -LogonType Interactive -RunLevel Highest
    Register-ScheduledTask $task -Action $action -Principal $principal | Out-Null
    Start-ScheduledTask $task
    Check (Wait-For { $script:next = Find-Light; $script:next } 30) 'it starts with only the icon'
    $script:ui = $next
    Start-Sleep 3
    Check (!(Get-GraphicsModules $ui) -and (Get-Main $ui) -eq [IntPtr]::Zero) 'the interface was never loaded'
    $null = Measure-Rest 'started at sign-in'
    Exit-Light 'started at sign-in' { Click-Icon $ui }
    Enter-Light 'window of the task'
    # The task has ended with its process, which must not take the new one along.
    Start-Sleep 12
    Check (!$ui.HasExited -and (Get-Tray $ui) -ne [IntPtr]::Zero) 'the icon stays after the end of the task'
    Exit-Light 'after the end of the task' { Click-Icon $ui }

    Write-Host 'Quit'
    Enter-Light 'closed window'
    Check (Test-Step { if (!$ui.HasExited) { Choose-Entry $ui 1 } } { $ui.HasExited }) 'the menu entry ends it'
    Check (@(Get-Uis).Count -eq 0 -and (Get-Service TunnelLatch).Status -eq 'Running') 'only the service runs'
    Check ((Ctl status).Contains('enabled = true')) 'the protection stays on'
    foreach ($wait in 0, 60, 1500) {
        Start-Ui $home_
        $null = [TLDesktop]::PostMessage((Get-Main $ui), 0x10, [IntPtr]::Zero, [IntPtr]::Zero)
        Start-Sleep -Milliseconds $wait
        # As the setup program does before it replaces the files.
        Start-Process $exe '--quit' -Wait
        Check (Wait-For { !(Get-Uis) } 5) "the setup program ends it $wait ms after the window was closed"
    }

    Write-Host 'No usable graphics device'
    $env:WGPU_BACKEND = 'vulkan'
    try { $script:ui = Start-Process $exe '--tray' -PassThru } finally { Remove-Item Env:WGPU_BACKEND }
    Check (Wait-For { Find-Light } 30) 'the icon needs none'
    $old = $ui
    Click-Icon $ui
    $dialog = { [TLDesktop]::Find($old.Id, '#32770', 'TunnelLatch') }
    Check (Wait-For { (& $dialog) -ne [IntPtr]::Zero } 30) 'a message appears instead of the window'
    $null = [TLDesktop]::PostMessage((& $dialog), 0x10, [IntPtr]::Zero, [IntPtr]::Zero)
    Check (Wait-For { $script:next = Find-Light; $old.HasExited -and $script:next } 20) 'the icon stays, in a new process'

    Write-Host 'Turned off again'
    Stop-Ui
    Set-Setting LightTray 0
    Start-Ui $home_ -Tray
    Show-ByIcon 'hidden window'
    Hide 'closed window'
    Check (@(Get-Uis)[0].Id -eq $ui.Id) 'the window stays in memory'

    # Last, because a hosted Windows 11 then shows the setup pages again.
    Write-Host 'Explorer starts again'
    function Get-Bar { [TLDesktop]::FindWindow('Shell_TrayWnd', [NullString]::Value) }
    Set-Setting LightTray 1
    Stop-Ui
    $script:ui = Start-Process $exe '--tray' -PassThru
    Check (Wait-For { Find-Light } 30) 'there is only the icon'
    Start-Sleep 2
    Set-ItemProperty $logon AutoRestartShell 0
    Stop-Process -Name explorer -Force
    $null = Wait-For { (Get-Bar) -eq [IntPtr]::Zero }
    Start-Sleep 2
    Start-Process explorer.exe
    Check (Wait-For { (Get-Bar) -ne [IntPtr]::Zero } 60) 'there is a new taskbar'
    Wait-Desktop
    Start-Sleep 5
    Exit-Light 'icon in the new taskbar' { Click-Icon $ui }

    Write-Host 'Started before the taskbar'
    Stop-Ui
    Stop-Process -Name explorer -Force
    $null = Wait-For { (Get-Bar) -eq [IntPtr]::Zero }
    $script:ui = Start-Process $exe '--tray' -PassThru
    Start-Sleep 5
    Check (!$ui.HasExited -and (Get-Main $ui) -eq [IntPtr]::Zero) 'it waits for a place for its icon'
    Start-Process explorer.exe
    $null = Wait-For { (Get-Bar) -ne [IntPtr]::Zero } 60
    Wait-Desktop
    Start-Sleep 5
    Exit-Light 'icon that came later' { Click-Icon $ui }
} finally {
    Set-ItemProperty $logon AutoRestartShell $restart
    if (!(Get-Process explorer -ErrorAction SilentlyContinue)) { Start-Process explorer.exe }
    Stop-Ui
    Unregister-ScheduledTask $task -Confirm:$false -ErrorAction SilentlyContinue
    if (Test-Path $settings) { Remove-Item $settings -Recurse }
    if ($saved) {
        foreach ($p in $saved.PSObject.Properties) { if ($p.Name -notlike 'PS*') { Set-Setting $p.Name $p.Value } }
    }
    Remove-Lab
}
if ($script:failed) { throw "$script:failed checks failed." }
Write-Host 'All checks passed.'
