@echo off
setlocal

set "TL_SCRIPT=%~dp0Install.ps1"
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -Command "$ErrorActionPreference='Stop'; $argsLine='-NoProfile -ExecutionPolicy Bypass -File '+[char]34+$env:TL_SCRIPT+[char]34+' -Launch'; $p=Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -ArgumentList $argsLine -Verb RunAs -PassThru; $p.WaitForExit(); exit $p.ExitCode"
if errorlevel 1 (
    echo Install failed or was canceled. See the README for PowerShell instructions.
    pause
    exit /b 1
)
