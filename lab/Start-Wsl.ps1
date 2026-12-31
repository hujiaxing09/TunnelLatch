#Requires -Version 5.1
<#
Starts WSL 2 and leaves it running, for lab\Test-Updates.ps1 with
-WithVirtualMachine. Adds a small distribution to WSL. Remove it with
"wsl --unregister tunnellatch-test". Disposable machines only.
#>
[CmdletBinding()]
param([Parameter(Mandatory)] [switch] $Disposable)
$ErrorActionPreference = 'Stop'
if (!$Disposable) { throw 'Only for a disposable machine.' }
$env:WSL_UTF8 = 1
$name = 'tunnellatch-test'
$file = "$env:TEMP\$name.tar.gz"
$url = 'https://dl-cdn.alpinelinux.org/alpine/v3.20/releases/x86_64/alpine-minirootfs-3.20.3-x86_64.tar.gz'
Invoke-WebRequest $url -OutFile $file -UseBasicParsing
$hash = (Get-FileHash $file).Hash
if ($hash -ne 'D4E6FD67DCF75E40C451560AC7265166C2B72A0F38DDC9AAE756A7DE3D1EFA0C') { throw "Unexpected download $hash" }
wsl.exe --import $name "$env:SystemDrive\$name" $file --version 2
if ($LASTEXITCODE) { throw 'WSL 2 is not available.' }
Start-Process wsl.exe -ArgumentList '-d', $name, 'sleep', '3600' -WindowStyle Hidden
$wait = [Diagnostics.Stopwatch]::StartNew()
while (!(Get-Process vmmem* -ErrorAction SilentlyContinue)) {
    if ($wait.Elapsed.TotalSeconds -gt 60) { throw 'The virtual machine did not start.' }
    Start-Sleep 1
}
Get-Process vmmem* | Format-Table Id, ProcessName, StartTime
