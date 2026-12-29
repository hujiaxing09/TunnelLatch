@echo off
setlocal
echo This removes TunnelLatch, ALL protection rules, local policy and service logs.
choice /C YN /N /M "Continue uninstalling? [Y/N] "
if errorlevel 2 exit /b
set "TL_SCRIPT=%~dp0Uninstall.ps1"
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -Command "$ErrorActionPreference='Stop'; $argsLine='-NoProfile -ExecutionPolicy Bypass -File '+[char]34+$env:TL_SCRIPT+[char]34+' -RemoveProtection'; $p=Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -ArgumentList $argsLine -Verb RunAs -PassThru; $p.WaitForExit(); exit $p.ExitCode"
if errorlevel 1 (
    echo Uninstall failed or was canceled. See the README for PowerShell instructions.
    pause
    exit /b 1
)
