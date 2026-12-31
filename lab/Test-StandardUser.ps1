#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
Runs the unit tests as a user without administrator rights, as in an ordinary
build. Creates a local user and removes it again. Disposable machines only.
#>
[CmdletBinding()]
param([Parameter(Mandatory)] [switch] $Disposable)
$ErrorActionPreference = 'Stop'
if (!$Disposable) { throw 'Only for a disposable machine.' }
$programs = cargo test --locked --workspace --no-run --message-format json |
    ForEach-Object { $_ | ConvertFrom-Json } |
    Where-Object { $_.reason -eq 'compiler-artifact' -and $_.profile.test -and $_.executable } |
    ForEach-Object executable
if ($LASTEXITCODE -or !$programs) { throw 'Build failed.' }
$name = 'tl-standard'
$work = "$env:SystemDrive\TLStandardUser"
$password = ConvertTo-SecureString ("Aa1!" + [guid]::NewGuid()) -AsPlainText -Force
New-Item -ItemType Directory $work | Out-Null
New-LocalUser $name -Password $password | Out-Null
try {
    Add-LocalGroupMember -SID S-1-5-32-545 -Member $name
    icacls $work /grant "${name}:(OI)(CI)M" | Out-Null
    $credential = New-Object Management.Automation.PSCredential "$env:COMPUTERNAME\$name", $password
    function Run([string] $exe, [string] $list) {
        $copy = Join-Path $work (Split-Path -Leaf $exe)
        # After a run, Windows can keep the file in use for a while.
        if (!(Test-Path -LiteralPath $copy)) { Copy-Item -LiteralPath $exe -Destination $copy }
        # The folders of the calling administrator are closed to this user. Tests
        # name theirs by PID, which Windows can use again in the next run.
        $temp = Join-Path $work ([guid]::NewGuid())
        New-Item -ItemType Directory $temp | Out-Null
        [IO.File]::WriteAllText("$work\run.cmd", "@set TEMP=$temp`r`n@set TMP=$temp`r`n@`"$copy`" $list > `"$work\out.txt`" 2>&1`r`n@exit /b %ERRORLEVEL%`r`n")
        $p = Start-Process "$env:SystemRoot\System32\cmd.exe" "/d /c $work\run.cmd" -Credential $credential -LoadUserProfile -WorkingDirectory $work -WindowStyle Hidden -PassThru
        $null = $p.Handle
        $p.WaitForExit()
        Get-Content "$work\out.txt" -Encoding UTF8 | Out-Host
        $p.ExitCode
    }
    foreach ($exe in $programs) {
        $code = Run $exe ''
        if ($code) { throw "$exe failed with $code as a standard user." }
    }
    # The difference in rights is real: what needs them has to fail, not pass.
    $library = $programs | Where-Object { (Split-Path -Leaf $_) -clike 'tunnellatch-*' } | Select-Object -First 1
    # These depend on the times of files and processes.
    foreach ($i in 1..10) {
        if (Run $library 'short_') { throw "Run $i of the tests with 8.3 names failed." }
    }
    if ((Run $library '--ignored --exact policy::tests::elevated_folder_rule_with_the_real_shared_folders') -eq 0) {
        throw 'This user has more rights than a standard user.'
    }
    Write-Host 'All unit tests passed as a standard user.'
} finally {
    Remove-LocalUser $name
    Remove-Item -Recurse -Force -LiteralPath $work -ErrorAction Continue
}
exit 0
