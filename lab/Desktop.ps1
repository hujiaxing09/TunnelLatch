#Requires -Version 5.1
<#
Functions for the lab scripts that use the real window of the interface, its
tray icon and the mouse. Load them with a dot. They need a signed-in desktop
that nobody else uses meanwhile.
#>
Add-Type -ReferencedAssemblies System.Drawing @'
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
public static class TLDesktop {
    delegate bool Each(IntPtr window, IntPtr data);
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left, Top, Right, Bottom; }
    [StructLayout(LayoutKind.Sequential)] struct IconId { public uint Size; public IntPtr Window; public uint Id; public Guid Guid; }
    [DllImport("user32.dll")] static extern bool EnumWindows(Each each, IntPtr data);
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr window, out uint pid);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassName(IntPtr window, StringBuilder text, int size);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetWindowText(IntPtr window, StringBuilder text, int size);
    [DllImport("user32.dll")] static extern bool GetWindowRect(IntPtr window, out RECT rect);
    [DllImport("user32.dll")] static extern IntPtr SendMessageTimeout(IntPtr window, uint message, IntPtr w, IntPtr l, uint flags, uint time, out IntPtr result);
    [DllImport("user32.dll")] static extern IntPtr GetDlgItem(IntPtr dialog, int id);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern IntPtr SendMessage(IntPtr window, uint message, IntPtr size, StringBuilder text);
    [DllImport("user32.dll")] static extern bool SetCursorPos(int x, int y);
    [DllImport("user32.dll")] static extern void mouse_event(uint flags, int x, int y, int data, IntPtr extra);
    [DllImport("user32.dll")] static extern IntPtr WindowFromPoint(Point point);
    [DllImport("user32.dll")] static extern uint GetMenuState(IntPtr menu, uint entry, uint flags);
    [DllImport("user32.dll")] static extern IntPtr GetAncestor(IntPtr window, uint kind);
    [DllImport("user32.dll")] static extern bool SetProcessDPIAware();
    [DllImport("shell32.dll")] static extern int Shell_NotifyIconGetRect(ref IconId id, out RECT rect);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr FindWindow(string name, string title);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr window);
    [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr window);
    [DllImport("user32.dll")] public static extern bool IsZoomed(IntPtr window);
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr window, uint message, IntPtr w, IntPtr l);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr window, int how);
    [DllImport("user32.dll")] public static extern bool MoveWindow(IntPtr window, int x, int y, int width, int height, bool paint);
    static TLDesktop() { SetProcessDPIAware(); }
    public static IntPtr Find(int pid, string name, string title) {
        var found = IntPtr.Zero;
        EnumWindows((window, data) => {
            uint owner; GetWindowThreadProcessId(window, out owner);
            var text = new StringBuilder(256); GetClassName(window, text, 256);
            if (owner != pid || text.ToString() != name) return true;
            GetWindowText(window, text, 256);
            if (!text.ToString().StartsWith(title)) return true;
            found = window;
            return false;
        }, IntPtr.Zero);
        return found;
    }
    public static RECT Place(IntPtr window) { RECT rect; GetWindowRect(window, out rect); return rect; }
    public static bool Answers(IntPtr window) { IntPtr result; return SendMessageTimeout(window, 0, IntPtr.Zero, IntPtr.Zero, 2, 5000, out result) != IntPtr.Zero; }
    public static bool OnTop(IntPtr window) { var r = Place(window); return At((r.Left + r.Right) / 2, (r.Top + r.Bottom) / 2) == window; }
    // Whether the mouse has reached an entry of an open menu.
    public static bool Marked(IntPtr menu, int entry) {
        IntPtr handle;
        if (SendMessageTimeout(menu, 0x1E1, IntPtr.Zero, IntPtr.Zero, 2, 2000, out handle) == IntPtr.Zero) return false;
        return (GetMenuState(handle, (uint) entry, 0x400) & 0x80) != 0;
    }
    public static IntPtr At(int x, int y) { return GetAncestor(WindowFromPoint(new Point(x, y)), 2); }
    public static int Owner(IntPtr window) { uint pid; GetWindowThreadProcessId(window, out pid); return (int) pid; }
    public static string Name(IntPtr window) { var text = new StringBuilder(256); GetClassName(window, text, 256); return text.ToString(); }
    // What a message box says.
    public static string Message(IntPtr dialog) { var text = new StringBuilder(2048); SendMessage(GetDlgItem(dialog, 0xFFFF), 0xD, (IntPtr) 2048, text); return text.ToString(); }
    public static void Move(int x, int y) { SetCursorPos(x, y); mouse_event(1, 1, 0, 0, IntPtr.Zero); mouse_event(1, -1, 0, 0, IntPtr.Zero); }
    public static void Click(int x, int y, bool right) {
        Move(x, y); Thread.Sleep(120);
        mouse_event(right ? 8u : 2u, 0, 0, 0, IntPtr.Zero); Thread.Sleep(50);
        mouse_event(right ? 16u : 4u, 0, 0, 0, IntPtr.Zero);
    }
    // The place of the tray icon, or of the button that opens the hidden icons.
    public static int Icon(IntPtr tray, out RECT rect) {
        var id = new IconId { Window = tray, Id = 1, Guid = new Guid("94cb19d6-9534-47da-845d-08f62ab77c90") };
        id.Size = (uint) Marshal.SizeOf(typeof(IconId));
        return Shell_NotifyIconGetRect(ref id, out rect);
    }
    // The picture on the screen, as a grid of colors.
    public static int[] Look(IntPtr window) {
        var r = Place(window);
        int width = r.Right - r.Left, height = r.Bottom - r.Top;
        var list = new List<int>();
        if (width < 100 || height < 100) return list.ToArray();
        using (var image = new Bitmap(width, height)) {
            using (var g = Graphics.FromImage(image)) g.CopyFromScreen(r.Left, r.Top, 0, 0, image.Size);
            for (int y = 40; y < height - 10; y += 6) for (int x = 12; x < width - 12; x += 6) list.Add(image.GetPixel(x, y).ToArgb());
        }
        return list.ToArray();
    }
    // The end of a fade can be rounded to the next value, which nobody sees.
    static bool Same(int a, int b) {
        for (int i = 0; i < 32; i += 8) if (Math.Abs((a >> i & 255) - (b >> i & 255)) > 2) return false;
        return true;
    }
    public static double Differ(int[] a, int[] b) {
        if (a.Length != b.Length || a.Length == 0) return 1;
        int n = 0;
        for (int i = 0; i < a.Length; i++) if (!Same(a[i], b[i])) n++;
        return (double) n / a.Length;
    }
}
'@

function Wait-For([scriptblock] $what, [double] $seconds = 10) {
    $time = [Diagnostics.Stopwatch]::StartNew()
    do { if (& $what) { return $true }; Start-Sleep -Milliseconds 50 } while ($time.Elapsed.TotalSeconds -lt $seconds)
    $false
}
function Get-Main($process) { [TLDesktop]::Find($process.Id, 'Window Class', 'TunnelLatch') }
function Get-Tray($process) { [TLDesktop]::Find($process.Id, 'tray_icon_app', '') }
# The window of another program that has the focus or covers the interface.
function Get-Stranger {
    $r = [TLDesktop]::Place((Get-Main $ui))
    $places = [TLDesktop]::GetForegroundWindow(), [TLDesktop]::At(($r.Left + $r.Right) / 2, ($r.Top + $r.Bottom) / 2), [TLDesktop]::At($r.Right - 28, $r.Top + 14)
    foreach ($w in $places) {
        $name = (Get-Process -Id ([TLDesktop]::Owner($w)) -ErrorAction SilentlyContinue).ProcessName
        if ($name -and $name -notin 'TunnelLatch', 'explorer') { return @{ Window = $w; Name = $name } }
    }
}
# Does something with the mouse and tells whether it worked. The consoles of a
# hosted runner come to the front by themselves, where they take the click and
# close the menu. Only if there is such a window after a failure, it is minimized
# and the step repeated. Otherwise the first failure counts.
function Test-Step([scriptblock] $act, [scriptblock] $done) {
    foreach ($try in 1..5) {
        $problem = ''
        try { & $act; if (Wait-For $done) { return $true } } catch { $problem = " $_" }
        $front = Get-Stranger
        if (!$front) { if ($problem) { Write-Host "       $problem" }; return $false }
        Write-Host "        $($front.Name) came to the front$problem, try $try"
        $null = [TLDesktop]::ShowWindow($front.Window, 6)
        Start-Sleep 1
    }
    $false
}
# Which window covers the middle of this one, and which one has the focus.
function Get-Front([IntPtr] $window) {
    $r = [TLDesktop]::Place($window)
    $names = foreach ($w in [TLDesktop]::At(($r.Left + $r.Right) / 2, ($r.Top + $r.Bottom) / 2), [TLDesktop]::GetForegroundWindow()) {
        "$((Get-Process -Id ([TLDesktop]::Owner($w)) -ErrorAction SilentlyContinue).ProcessName) '$([TLDesktop]::Name($w))'"
    }
    "$($names[0]), focus $($names[1])"
}
function Test-Shown($process) { $w = Get-Main $process; [TLDesktop]::IsWindowVisible($w) -and ![TLDesktop]::IsIconic($w) }
function Test-Hidden($process) { $w = Get-Main $process; $w -ne [IntPtr]::Zero -and ![TLDesktop]::IsWindowVisible($w) }
# Whether the window is in front and draws what the mouse does: two pages of the
# navigation have to look different.
function Test-Live($process) {
    $w = Get-Main $process
    if (![TLDesktop]::Answers($w) -or ![TLDesktop]::OnTop($w)) { return $false }
    $r = [TLDesktop]::Place($w)
    function Page([int] $y) { [TLDesktop]::Click($r.Left + 108, $r.Top + 31 + $y, $false) }
    Page 177
    Start-Sleep -Milliseconds 800
    $before = [TLDesktop]::Look($w)
    Page 281
    $live = Wait-For { [TLDesktop]::Differ($before, [TLDesktop]::Look($w)) -gt 0.02 } 8
    Page 125
    $live
}
function Close-Window($process) {
    $w = Get-Main $process
    $r = [TLDesktop]::Place($w)
    $over = [TLDesktop]::At($r.Right - 28, $r.Top + 14)
    if ($over -ne $w) { throw "'$([TLDesktop]::Name($over))' is over the button that closes the window." }
    [TLDesktop]::Click($r.Right - 28, $r.Top + 14, $false)
}
# Clicks the tray icon itself. New icons are among the hidden ones, which open
# with a click on their button. Windows 11 then names the place of the button,
# and Windows 10 also says so with the result.
function Click-Icon($process, [switch] $Right) {
    $tray = Get-Tray $process
    # Not every process of Explorer has the taskbar.
    $bar = [TLDesktop]::Place([TLDesktop]::FindWindow('Shell_TrayWnd', [NullString]::Value))
    $r = New-Object TLDesktop+RECT
    $old = [Environment]::OSVersion.Version.Build -lt 22000
    function Get-Still {
        $last = ''
        $same = 0
        foreach ($i in 1..150) {
            $result = [TLDesktop]::Icon($tray, [ref] $r)
            $inBar = $r.Top -ge $bar.Top
            $now = "$result $($r.Left) $($r.Top)"
            $same = if ($now -eq $last) { $same + 1 } else { 0 }
            # Windows 10 puts the icon into the taskbar while it shows a
            # notification, and moves it away under the first click.
            if ($same -ge 8 -and !($old -and $inBar -and $result -eq 0)) { break }
            $last = $now
            Start-Sleep -Milliseconds 200
        }
        @{ Hidden = $inBar -and !($old -and $result -eq 0); X = $r.Left; Y = $r.Top }
    }
    $icon = Get-Still
    # They close again when another window gets the focus.
    foreach ($try in 1..5) {
        if (!$icon.Hidden) { break }
        [TLDesktop]::Click($icon.X + 8, $icon.Y + 12, $false)
        $null = Wait-For { $null = [TLDesktop]::Icon($tray, [ref] $r); $r.Top -lt $bar.Top } 5
        $icon = Get-Still
        if ($icon.Hidden) { Write-Host "        the hidden icons are not open, '$([TLDesktop]::Name([TLDesktop]::GetForegroundWindow()))' has the focus, try $try" }
    }
    if ($icon.Hidden) { throw 'The hidden icons did not open.' }
    [TLDesktop]::Click($icon.X + 12, $icon.Y + 12, $Right)
}
# 0 is the entry that shows the window, 1 the one that quits. Windows closes a
# menu when another window gets the focus, such as the terminal of the runner.
# Nothing was chosen then, so it is opened again and the log says so.
function Choose-Entry($process, [int] $entry) {
    $menu = { [TLDesktop]::Find($process.Id, '#32768', '') }
    foreach ($try in 1..3) {
        Click-Icon $process -Right
        if (!(Wait-For { [TLDesktop]::IsWindowVisible((& $menu)) } 5)) { throw 'The menu of the tray icon did not open.' }
        $window = & $menu
        $r = [TLDesktop]::Place($window)
        $height = ($r.Bottom - $r.Top) / 2
        $x = ($r.Left + $r.Right) / 2
        $y = $r.Top + $height * $entry + $height / 2
        # It can also be new or behind a notification, and would miss the click.
        # The entry has to answer to the mouse first.
        $ready = Wait-For {
            [TLDesktop]::Move($x, $y)
            Start-Sleep -Milliseconds 100
            [TLDesktop]::Marked($window, $entry) -or ![TLDesktop]::IsWindowVisible($window)
        } 20
        if ([TLDesktop]::IsWindowVisible($window)) {
            if (!$ready) { throw 'The menu of the tray icon does not react.' }
            [TLDesktop]::Click($x, $y, $false)
            if (!(Wait-For { ![TLDesktop]::IsWindowVisible($window) } 5)) { throw 'The menu of the tray icon stays open.' }
            return
        }
        Write-Host "        the menu closed without a click, '$([TLDesktop]::Name([TLDesktop]::GetForegroundWindow()))' has the focus, try $try"
        Start-Sleep 1
    }
    throw 'The menu of the tray icon does not stay open.'
}

# The interface with its own service. The scripts that use it set $Binaries and
# $home_, the folder that holds the programs until the end.
$script:failed = 0
$ui = $null
# Before anything that Remove-Lab or Stop-Ui could harm.
function Confirm-Free {
    if (Get-Service TunnelLatch -ErrorAction SilentlyContinue) { throw 'TunnelLatch is already installed.' }
    if (Get-Process TunnelLatch -ErrorAction SilentlyContinue) { throw 'The interface is already running.' }
}
function Install-Lab {
    $bin = (Resolve-Path -LiteralPath $Binaries).Path
    New-Item -ItemType Directory -Path $home_, "$home_\log" | Out-Null
    foreach ($exe in 'TunnelLatch.exe', 'tlservice.exe', 'tlctl.exe', 'tlrecover.exe', 'tlprobe.exe') { Copy-Item "$bin\$exe" $home_ }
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
}
function Remove-Lab {
    if (Get-Service TunnelLatch -ErrorAction SilentlyContinue) {
        Stop-Service TunnelLatch -ErrorAction Continue
        & "$home_\tlrecover.exe" cleanup --confirm
        & "$env:SystemRoot\System32\sc.exe" delete TunnelLatch | Out-Null
    }
    Start-Sleep 1
    Remove-Item -Recurse -Force -LiteralPath $home_ -ErrorAction Continue
}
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
# Percent of one core.
function Get-Load([double] $seconds) {
    $ui.Refresh()
    $before = $ui.TotalProcessorTime
    $clock = [Diagnostics.Stopwatch]::StartNew()
    Start-Sleep -Milliseconds (1000 * $seconds)
    $ui.Refresh()
    100 * ($ui.TotalProcessorTime - $before).TotalMilliseconds / $clock.ElapsedMilliseconds
}
# It reads the state and the processes every few seconds, which takes little. The
# last frames while a window goes away do not count.
function Check-Idle([string] $what, [int] $seconds = 4) {
    Start-Sleep 3
    $load = Get-Load $seconds
    Check ($load -lt 10) ('{0}  leaves the processor alone, {1:n1}% of a core' -f $what, $load)
}
function Get-Usage {
    $ui.Refresh()
    @{ Private = $ui.PrivateMemorySize64 / 1MB; Shared = $ui.WorkingSet64 / 1MB; Handles = $ui.HandleCount }
}
function Show-Usage($usage) { '{0:n1} MB private, {1:n1} MB working set, {2} handles' -f $usage.Private, $usage.Shared, $usage.Handles }
function Open-Page([int] $y) {
    $r = [TLDesktop]::Place((Get-Main $ui))
    [TLDesktop]::Click($r.Left + 108, $r.Top + 31 + $y, $false)
    Start-Sleep -Milliseconds 250
}
# It reads the state every few seconds and logs every change.
function Set-Protection([string] $change) {
    $lines = @(Get-Content "$home_\log\ui.log").Count
    $null = Ctl $change
    Check (Wait-For { @(Get-Content "$home_\log\ui.log").Count -gt $lines } 20) "$change  reaches the interface"
}
# As from the start menu while the interface runs.
function Start-Again([string] $folder, [string] $what) {
    $second = Start-Process "$folder\TunnelLatch.exe" -PassThru
    Check ($second.WaitForExit(20000)) "$what  the second start ends"
    Back $what
    Check (@(Get-Process TunnelLatch).Count -eq 1) "$what  only one interface"
}
