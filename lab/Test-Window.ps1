#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
Checks that the window of the interface comes back from the tray and the
taskbar however it was started, that there is only one, and that quitting it
leaves the protection alone. Uses the real service, tray icon and mouse, creates
a service, WFP rules, a junction and a drive letter, and removes them at the
end. Disposable machines with a signed-in desktop only.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $Binaries,
    [Parameter(Mandatory)] [switch] $Disposable
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3
if (!$Disposable) { throw 'Only for a disposable machine.' }
if (Get-Service TunnelLatch -ErrorAction SilentlyContinue) { throw 'TunnelLatch is already installed.' }
if (Get-Process TunnelLatch -ErrorAction SilentlyContinue) { throw 'The interface is already running.' }
$bin = (Resolve-Path -LiteralPath $Binaries).Path
$home_ = "$env:ProgramFiles\TunnelLatchWindowTest"
$link = "$env:SystemDrive\TLWindowLink"
$drive = 'S:'
foreach ($dir in $home_, $link, "$drive\") { if (Test-Path -LiteralPath $dir) { throw "$dir exists." } }
New-Item -ItemType Directory -Path $home_ | Out-Null
foreach ($exe in 'TunnelLatch.exe', 'tlservice.exe', 'tlctl.exe', 'tlrecover.exe', 'tlprobe.exe') { Copy-Item "$bin\$exe" $home_ }
$script:failed = 0
$ui = $null
. "$PSScriptRoot\TestPackage.ps1"
. "$PSScriptRoot\Desktop.ps1"

function Check([bool] $ok, [string] $what) {
    if ($ok) { Write-Host "  ok    $what"; return }
    $script:failed++
    $w = if ($ui -and !$ui.HasExited) { Get-Main $ui } else { [IntPtr]::Zero }
    Write-Host "  FAIL  $what  (visible $([TLDesktop]::IsWindowVisible($w)), minimized $([TLDesktop]::IsIconic($w)), in front $(Get-Front $w), interfaces $(@(Get-Process TunnelLatch -ErrorAction SilentlyContinue).Count))"
}
function Ctl {
    $out = & "$home_\tlctl.exe" @args 2>&1 | Out-String
    if ($LASTEXITCODE) { throw "tlctl $args failed: $out" }
    $out
}
function Stop-Ui {
    Get-Process TunnelLatch -ErrorAction SilentlyContinue | ForEach-Object { $_.Kill(); $_.WaitForExit() }
}
function Start-Ui([string] $folder, [switch] $Tray) {
    Stop-Ui
    $script:ui = if ($Tray) { Start-Process "$folder\TunnelLatch.exe" '--tray' -PassThru } else { Start-Process "$folder\TunnelLatch.exe" -PassThru }
    if (!(Wait-For { (Get-Tray $ui) -ne [IntPtr]::Zero } 60)) { throw 'The interface did not start.' }
    if ($Tray) { Start-Sleep 4; Check (Test-Hidden $ui) 'started in the tray without a window' }
    else { Check (Wait-For { Test-Shown $ui } 30) 'started with a window'; Start-Sleep 2 }
}
function Hide([string] $what) {
    Check (Test-Step { if (!(Test-Hidden $ui)) { Close-Window $ui } } { Test-Hidden $ui }) "$what  goes to the tray"
    Start-Sleep -Milliseconds 700
}
function Back([string] $what, [scriptblock] $how = {}) {
    Check (Test-Step { if (!(Test-Shown $ui)) { & $how } } { Test-Shown $ui }) "$what  is visible"
    Check (Test-Step { if (!(Test-Live $ui)) { throw 'It does not react.' } } { $true }) "$what  is in front and reacts"
}
function Show-ByMenu([string] $what) { Back $what { Choose-Entry $ui 0 } }
function Show-ByIcon([string] $what) { Back $what { Click-Icon $ui } }
# As from the start menu while the interface runs.
function Start-Again([string] $folder, [string] $what) {
    $second = Start-Process "$folder\TunnelLatch.exe" -PassThru
    Check ($second.WaitForExit(20000)) "$what  the second start ends"
    Back $what
    Check (@(Get-Process TunnelLatch).Count -eq 1) "$what  only one interface"
}

try {
    Wait-Desktop
    [IO.File]::WriteAllText("$home_\policy.toml", @'
version = 1
enabled = false
apps = []

[interface]
guid = "d1381089-d71d-4eb6-9b83-4e459c00f667"
description = "TL lab missing device"
kind = 53
'@)
    New-Service -Name TunnelLatch -BinaryPathName "`"$home_\tlservice.exe`"" -DependsOn BFE -StartupType Manual | Out-Null
    Start-Service TunnelLatch
    $null = Ctl add "$home_\tlprobe.exe"
    $null = Ctl enable
    New-Item -ItemType Junction -Path $link -Target $home_ | Out-Null
    subst $drive $home_
    foreach ($case in @(@{ Name = 'real folder'; Folder = $home_ }, @{ Name = 'junction'; Folder = $link }, @{ Name = 'drive letter for a folder'; Folder = $drive })) {
        Write-Host "Started by the $($case.Name)"
        Start-Ui $case.Folder
        foreach ($round in 1..2) {
            Hide 'closed window'
            Show-ByMenu 'menu entry'
            Hide 'closed window'
            Show-ByIcon 'click on the icon'
        }
        Hide 'closed window'
        Start-Again $case.Folder 'started again'
        Hide 'window that a second start has shown'
        Start-Again $home_ 'started again by the real path'
        Hide 'window that a second start has shown'
        Show-ByMenu 'menu entry after a second start'
    }

    Write-Host 'Started in the tray'
    foreach ($way in 'menu', 'icon', 'second start') {
        Start-Ui $link -Tray
        switch ($way) {
            'menu' { Show-ByMenu $way }
            'icon' { Show-ByIcon $way }
            default { Start-Again $home_ $way }
        }
        Hide "window shown by $way"
        Show-ByMenu 'menu entry'
    }

    Write-Host 'Minimized and maximized'
    $w = Get-Main $ui
    foreach ($way in 'menu', 'icon', 'second start') {
        $null = [TLDesktop]::ShowWindow($w, 6)
        Check (Wait-For { [TLDesktop]::IsIconic($w) }) 'minimized, still in the taskbar'
        switch ($way) {
            'menu' { Show-ByMenu "minimized, $way" }
            'icon' { Show-ByIcon "minimized, $way" }
            default { Start-Again $link "minimized, $way" }
        }
    }
    $null = [TLDesktop]::ShowWindow($w, 6)
    # The menu of the taskbar can close a minimized window.
    $null = [TLDesktop]::PostMessage($w, 0x10, [IntPtr]::Zero, [IntPtr]::Zero)
    Check (Wait-For { Test-Hidden $ui }) 'closed while minimized  goes to the tray'
    Show-ByMenu 'closed while minimized, menu'
    $null = [TLDesktop]::ShowWindow($w, 3)
    Start-Sleep 1
    Hide 'maximized window'
    Show-ByIcon 'maximized window'
    Check ([TLDesktop]::IsZoomed($w)) 'it is still maximized'

    Write-Host 'Started twice at once'
    foreach ($round in 1..3) {
        Stop-Ui
        $both = foreach ($folder in $home_, $link) { Start-Process "$folder\TunnelLatch.exe" -PassThru }
        Check (Wait-For { @($both | Where-Object HasExited).Count -eq 1 } 30) "round $round  one of them ends"
        $script:ui = $both | Where-Object { !$_.HasExited } | Select-Object -First 1
        Start-Sleep 3
        Back "round $round"
        Check (@(Get-Process TunnelLatch).Count -eq 1) "round $round  only one interface"
    }

    Write-Host 'Quit'
    Hide 'closed window'
    Check (Test-Step { if (!$ui.HasExited) { Choose-Entry $ui 1 } } { $ui.HasExited }) 'the menu entry ends the interface'
    Check ((Get-Service TunnelLatch).Status -eq 'Running') 'the service keeps running'
    Check ((Ctl status).Contains('enabled = true')) 'the protection stays on'
    # Windows PowerShell would take the message of the program for an error.
    $out = cmd /d /c "`"$home_\tlprobe.exe`" --tree-probe leaf tcp 127.0.0.1:9 2>&1" | Out-String
    Check ($out -match '10013') 'the protected program is still blocked'
    Stop-Service TunnelLatch
    $rules = & "$home_\tlrecover.exe" audit
    Check ($rules -eq 'persistent=4 boot=4') "all rules of the program are in place  $rules"
} finally {
    Stop-Ui
    cmd /d /c "subst $drive /d" | Out-Null
    if (Test-Path -LiteralPath $link) { cmd /d /c rmdir $link }
    if (Get-Service TunnelLatch -ErrorAction SilentlyContinue) {
        Stop-Service TunnelLatch -ErrorAction Continue
        & "$home_\tlrecover.exe" cleanup --confirm
        & "$env:SystemRoot\System32\sc.exe" delete TunnelLatch | Out-Null
    }
    Start-Sleep 1
    Remove-Item -Recurse -Force -LiteralPath $home_ -ErrorAction Continue
}
if ($script:failed) { throw "$script:failed checks failed." }
Write-Host 'All checks passed.'
