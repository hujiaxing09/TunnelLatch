#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
Checks that the window of the interface comes back from the tray and the
taskbar however it was started, that there is only one, that it needs no
processor time while nobody sees it and no more memory the longer it is used, and
that quitting it leaves the protection alone. Uses the real service, tray icon
and mouse, creates a service, WFP rules, a junction and a drive letter, and
removes them at the end. Disposable machines with a signed-in desktop only.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $Binaries,
    [Parameter(Mandatory)] [switch] $Disposable
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3
if (!$Disposable) { throw 'Only for a disposable machine.' }
$home_ = "$env:ProgramFiles\TunnelLatchWindowTest"
$link = "$env:SystemDrive\TLWindowLink"
$drive = 'S:'
foreach ($dir in $home_, $link, "$drive\") { if (Test-Path -LiteralPath $dir) { throw "$dir exists." } }
. "$PSScriptRoot\TestPackage.ps1"
. "$PSScriptRoot\Desktop.ps1"
Confirm-Free

try {
    Wait-Desktop
    Install-Lab
    New-Item -ItemType Junction -Path $link -Target $home_ | Out-Null
    subst $drive $home_
    foreach ($case in @(@{ Name = 'real folder'; Folder = $home_ }, @{ Name = 'junction'; Folder = $link }, @{ Name = 'drive letter for a folder'; Folder = $drive })) {
        Write-Host "Started by the $($case.Name)"
        Start-Ui $case.Folder
        foreach ($round in 1..2) {
            Hide 'closed window'
            if ($round -eq 1) { Check-Idle 'closed window' }
            Show-ByMenu 'menu entry'
            Hide 'closed window'
            Show-ByIcon 'click on the icon'
        }
        Hide 'closed window'
        Start-Again $case.Folder 'started again'
        Hide 'window that a second start has shown'
        Start-Again $home_ 'started again by the real path'
        Hide 'window that a second start has shown'
        Check-Idle 'window that a second start has shown'
        Show-ByMenu 'menu entry after a second start'
    }

    Write-Host 'Started in the tray'
    foreach ($way in 'menu', 'icon', 'second start') {
        Start-Ui $link -Tray
        Check-Idle 'started in the tray'
        switch ($way) {
            'menu' { Show-ByMenu $way }
            'icon' { Show-ByIcon $way }
            default { Start-Again $home_ $way }
        }
        Hide "window shown by $way"
        Check-Idle "window shown by $way"
        Show-ByMenu 'menu entry'
    }

    Write-Host 'Minimized and maximized'
    $w = Get-Main $ui
    foreach ($way in 'menu', 'icon', 'second start') {
        $null = [TLDesktop]::ShowWindow($w, 6)
        Check (Wait-For { [TLDesktop]::IsIconic($w) }) 'minimized, still in the taskbar'
        Check-Idle 'minimized'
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
    Check-Idle 'closed while minimized'
    Show-ByMenu 'closed while minimized, menu'
    $null = [TLDesktop]::ShowWindow($w, 3)
    Start-Sleep 1
    Hide 'maximized window'
    Check-Idle 'maximized window'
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

    Write-Host 'Memory'
    Start-Ui $home_
    $pages = 177, 229, 281, 125
    foreach ($y in $pages) { Open-Page $y }
    $start = Get-Usage
    # A driver of a graphics card takes memory of its own, which says nothing
    # about the interface.
    if (!(Get-CimInstance Win32_VideoController | Where-Object { $_.PNPDeviceID -like 'PCI\*' })) {
        Check ($start.Private -lt 100) "it takes little  $(Show-Usage $start)"
    }
    $back = $true
    foreach ($round in 1..10) {
        foreach ($y in $pages + $pages) { Open-Page $y }
        $back = $back -and (Test-Step { if (!(Test-Hidden $ui)) { Close-Window $ui } } { Test-Hidden $ui })
        $back = $back -and (Test-Step { if (!(Test-Shown $ui)) { Click-Icon $ui } } { Test-Shown $ui })
    }
    Check $back 'it comes back from the tray 10 times'
    Start-Sleep 2
    $end = Get-Usage
    Check ($end.Private -lt $start.Private + 12 -and $end.Handles -lt $start.Handles + 40) "80 changes of the page and 10 of the window take no more  $(Show-Usage $end)"

    Write-Host 'A listed program that is at work'
    Add-Type -OutputAssembly "$home_\TLBusy.exe" -OutputType ConsoleApplication @'
class TLBusy {
    static void Main(string[] args) {
        if (args.Length > 0) {
            // A group of processes that have nothing to do.
            var start = new System.Diagnostics.ProcessStartInfo(System.Reflection.Assembly.GetExecutingAssembly().Location, "0");
            start.UseShellExecute = false;
            for (int i = int.Parse(args[0]); i > 0; i--) System.Diagnostics.Process.Start(start);
            System.Threading.Thread.Sleep(-1);
        }
        var random = new System.Random();
        while (true) {
            int work = random.Next(5, 90);
            for (int i = 0; i < 10; i++) {
                var clock = System.Diagnostics.Stopwatch.StartNew();
                while (clock.ElapsedMilliseconds < work) { }
                System.Threading.Thread.Sleep(100 - work);
            }
        }
    }
}
'@
    $null = Ctl add "$home_\TLBusy.exe"
    # While the adapter is missing, the edge of every page flashes.
    Set-Protection disable
    $busy = Start-Process "$home_\TLBusy.exe" -PassThru -WindowStyle Hidden
    # A console that comes to the front changes the picture as well.
    function Test-Change([double] $least) { [TLDesktop]::Differ($script:before, [TLDesktop]::Look((Get-Main $ui))) -gt $least -and !(Get-Stranger) }
    foreach ($round in 1..3) {
        Check (Test-Step { Open-Page 177; Start-Sleep 2; $script:before = [TLDesktop]::Look((Get-Main $ui)) } { Test-Change 0 }) "round $round  the process page shows its usage"
    }
    Check (Test-Step { Open-Page 177; Start-Sleep 1; $script:before = [TLDesktop]::Look((Get-Main $ui)); Open-Page 281 } { Test-Change 0.02 }) 'another page opens'
    # Long enough for three updates. It may draw once for something else, such as
    # losing the focus to a console.
    Check-Idle 'another page' 12
    $busy.Kill()
    $busy.WaitForExit()

    Write-Host 'Groups of processes that open and close'
    $group = Start-Process "$home_\TLBusy.exe" 20 -PassThru -WindowStyle Hidden
    Check (Wait-For { @(Get-Process TLBusy).Count -eq 21 }) 'a program with 20 more processes runs'
    Open-Page 177
    Start-Sleep 3
    # The row of the main process, which is the only group.
    function Switch-Group { $r = [TLDesktop]::Place((Get-Main $ui)); [TLDesktop]::Click($r.Left + 430, $r.Top + 31 + 230, $false) }
    foreach ($what in 'opens', 'closes') {
        Check (Test-Step { $script:before = [TLDesktop]::Look((Get-Main $ui)); Switch-Group; Start-Sleep 1 } { Test-Change 0.02 }) "the group $what"
    }
    Switch-Group
    Start-Sleep 1
    # New numbers draw the page, but not more often than every 4 seconds. If the
    # group still moved, there would be no rest in between.
    $loads = foreach ($n in 1..6) { Get-Load 1.5 }
    $rest = ($loads | Measure-Object -Minimum).Minimum
    Check ($rest -lt 10) ('an open group leaves the processor alone between two updates, {0} % of a core' -f (($loads | ForEach-Object { '{0:n1}' -f $_ }) -join ' '))
    $start = Get-Usage
    foreach ($n in 1..40) { Switch-Group; Start-Sleep -Milliseconds 400 }
    Start-Sleep 2
    $end = Get-Usage
    Check ($end.Private -lt $start.Private + 8 -and $end.Handles -lt $start.Handles + 20) "40 changes take no more memory  $(Show-Usage $end), $(Show-Usage $start) before"
    # It goes away in the middle of a movement.
    Switch-Group
    Hide 'window with a moving group'
    Check-Idle 'window with a moving group'
    Show-ByIcon 'window with a moving group'
    Get-Process TLBusy | ForEach-Object { $_.Kill(); $_.WaitForExit() }
    $null = Ctl remove 2
    Set-Protection enable
    Open-Page 125

    Write-Host 'Protection changes while the window is in the tray'
    Hide 'closed window'
    Set-Protection disable
    Set-Protection enable
    Check-Idle 'after the changes'

    Write-Host 'Quit'
    Check (Test-Step { if (!$ui.HasExited) { Choose-Entry $ui 1 } } { $ui.HasExited }) 'the menu entry ends the interface'
    Check ((Get-Service TunnelLatch).Status -eq 'Running') 'the service keeps running'
    Check ((Ctl status).Contains('enabled = true')) 'the protection stays on'
    # Windows PowerShell would take the message of the program for an error.
    $out = cmd /d /c "`"$home_\tlprobe.exe`" --tree-probe leaf tcp 127.0.0.1:9 2>&1" | Out-String
    Check ($out -match '10013') 'the protected program is still blocked'
    Stop-Service TunnelLatch
    $rules = & "$home_\tlrecover.exe" audit
    Check ($rules -eq 'persistent=4 boot=4') "all rules of the program are in place  $rules"

    Write-Host 'No usable graphics device'
    $env:WGPU_BACKEND = 'vulkan'
    try { $ui = Start-Process "$home_\TunnelLatch.exe" -PassThru } finally { Remove-Item Env:WGPU_BACKEND }
    $dialog = { [TLDesktop]::Find($ui.Id, '#32770', 'TunnelLatch') }
    Check (Wait-For { (& $dialog) -ne [IntPtr]::Zero } 30) 'a message appears'
    # The box is there a moment before its text.
    $null = Wait-For { [TLDesktop]::Message((& $dialog)).Length -gt 10 }
    $text = [TLDesktop]::Message((& $dialog))
    Check ($text.Length -gt 10) "it gives the reason  $($text -replace '\s+', ' ')"
    $null = [TLDesktop]::PostMessage((& $dialog), 0x10, [IntPtr]::Zero, [IntPtr]::Zero)
    Check ($ui.WaitForExit(10000)) 'the interface ends after it'
} finally {
    Stop-Ui
    Get-Process TLBusy -ErrorAction SilentlyContinue | ForEach-Object { $_.Kill(); $_.WaitForExit() }
    cmd /d /c "subst $drive /d" | Out-Null
    if (Test-Path -LiteralPath $link) { cmd /d /c rmdir $link }
    Remove-Lab
}
if ($script:failed) { throw "$script:failed checks failed." }
Write-Host 'All checks passed.'
