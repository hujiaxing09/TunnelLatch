Unicode true
RequestExecutionLevel admin
ManifestSupportedOS all
SetCompressor /SOLID lzma
!include "MUI2.nsh"
!include "nsDialogs.nsh"
!include "x64.nsh"
!include "WinVer.nsh"
!include "WordFunc.nsh"

!define MUI_ICON "..\gui\assets\TunnelLatch.ico"
!define MUI_UNICON "..\gui\assets\TunnelLatch.ico"
!define PS "$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
InstallDir "$PROGRAMFILES64\TunnelLatch"
; A parent PowerShell 7 session can export incompatible modules to Windows PowerShell.
!macro UseWindowsModules
    System::Call 'kernel32::SetEnvironmentVariableW(w "PSModulePath", w "$WINDIR\System32\WindowsPowerShell\v1.0\Modules")'
!macroend
Name "TunnelLatch 标准版 ${VERSION}"
VIProductVersion "${VERSION}.0"
VIAddVersionKey /LANG=2052 "ProductName" "TunnelLatch"
VIAddVersionKey /LANG=2052 "FileDescription" "TunnelLatch 标准版安装程序"
VIAddVersionKey /LANG=2052 "FileVersion" "${VERSION}"
VIAddVersionKey /LANG=2052 "ProductVersion" "${VERSION}"
VIAddVersionKey /LANG=2052 "LegalCopyright" "TunnelLatch contributors"
!define DESCRIPTION "使用 Windows 自带的 WFP，安装桌面界面和后台服务。保护默认关闭，仅作用于手动添加的 EXE。"
!define MUI_UNCONFIRMPAGE_TEXT_TOP "请先从托盘退出 TunnelLatch。卸载将清除保护规则、本地配置和日志，移除后台服务。"
OutFile "${OUTPUT}"
ShowInstDetails show
ShowUninstDetails show
Var StartupBox
Var StartupArg
; Version of the installation that is updated in place, or empty.
Var Installed

!define MUI_DIRECTORYPAGE_TEXT_TOP "请选择本机固定磁盘上的专用空目录。配置和日志会保存在该目录中。若普通权限的程序可以修改上级目录，请选择系统盘上的新路径。安装器会在此创建指向 Program Files 下受保护目录的联接。"
!define MUI_PAGE_CUSTOMFUNCTION_PRE SkipWhenUpdating
!insertmacro MUI_PAGE_DIRECTORY
Page custom Options OptionsLeave
!insertmacro MUI_PAGE_INSTFILES
!define MUI_FINISHPAGE_RUN
!define MUI_FINISHPAGE_RUN_FUNCTION LaunchInstalledApp
!define MUI_FINISHPAGE_RUN_TEXT "打开 TunnelLatch"
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "SimpChinese"

Function .onInit
    ${IfNot} ${IsNativeAMD64}
    ${OrIfNot} ${AtLeastBuild} 19041
        MessageBox MB_ICONSTOP "需要 x64 版 Windows 10 2004 或更新版本。" /SD IDOK
        Abort
    ${EndIf}
    SetRegView 64
    ReadRegStr $0 HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\TunnelLatch" "InstallLocation"
    ${If} $0 != ""
        StrCpy $INSTDIR $0
        ReadRegStr $Installed HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\TunnelLatch" "DisplayVersion"
        ${If} $Installed == ""
            MessageBox MB_ICONSTOP "已有安装的登记信息不完整，请先备份配置并卸载旧版本。" /SD IDOK
            Abort
        ${EndIf}
        ${VersionCompare} "$Installed" "${VERSION}" $1
        ${If} $1 == 1
            MessageBox MB_ICONSTOP "已安装更新的版本 $Installed。如需改用 ${VERSION}，请先备份配置并卸载。" /SD IDOK
            Abort
        ${EndIf}
    ${EndIf}
FunctionEnd

Function SkipWhenUpdating
    ${If} $Installed != ""
        Abort
    ${EndIf}
FunctionEnd

Function Options
    ${If} $Installed != ""
        Call UpdateSummary
        Return
    ${EndIf}
    !insertmacro MUI_HEADER_TEXT "安装 TunnelLatch" "版本 ${VERSION}   ·   Windows x64"
    nsDialogs::Create 1018
    Pop $0
    ${NSD_CreateLabel} 0 4u 100% 26u "${DESCRIPTION}"
    Pop $0
    ${NSD_CreateLabel} 0 32u 100% 34u "安装位置　$INSTDIR$\r$\n日志目录　$INSTDIR\log"
    Pop $0
    ${NSD_CreateCheckbox} 0 68u 100% 16u "开机自启动（登录后收起到系统托盘）"
    Pop $StartupBox
    ${NSD_CreateLabel} 12u 90u 92% 35u "仅对本次安装使用的管理员账户生效。之后可在「偏好设置」中更改。"
    Pop $0
    nsDialogs::Show
FunctionEnd

Function UpdateSummary
    !insertmacro MUI_HEADER_TEXT "更新 TunnelLatch" "版本 ${VERSION}   ·   Windows x64"
    nsDialogs::Create 1018
    Pop $0
    ${If} $Installed == "${VERSION}"
        StrCpy $1 "将重新安装 ${VERSION}，用于修复或替换同一版本的文件。"
    ${Else}
        StrCpy $1 "将从 $Installed 更新到 ${VERSION}，无需先卸载。"
    ${EndIf}
    ${NSD_CreateLabel} 0 4u 100% 14u "$1"
    Pop $0
    ${NSD_CreateLabel} 0 22u 100% 14u "安装位置　$INSTDIR"
    Pop $0
    ${NSD_CreateLabel} 0 40u 100% 24u "应用列表、网卡设置、日志和自启动设置都会保留。如果更新失败，会自动恢复当前版本。"
    Pop $0
    ${NSD_CreateLabel} 0 70u 100% 46u "更新时会自动关闭 TunnelLatch 界面和测试程序。受保护的应用会短暂断网，期间保持阻断，不会改走其他网络。正在进行的远程连接会中断，请选择合适的时间。"
    Pop $0
    GetDlgItem $0 $HWNDPARENT 1
    SendMessage $0 ${WM_SETTEXT} 0 "STR:更新(&U)"
    ; The page before this one is skipped, so there is nothing to go back to.
    GetDlgItem $0 $HWNDPARENT 3
    EnableWindow $0 0
    nsDialogs::Show
FunctionEnd

Function OptionsLeave
    StrCpy $StartupArg ""
    ${If} $Installed != ""
        Return
    ${EndIf}
    ${NSD_GetState} $StartupBox $0
    ${If} $0 == ${BST_CHECKED}
        StrCpy $StartupArg "-AutoStart"
    ${EndIf}
FunctionEnd

Section
    InitPluginsDir
    SetOutPath "$PLUGINSDIR"
    File "${STAGE}\Install.ps1"
    File "${STAGE}\Uninstall.ps1"
    File "${STAGE}\THIRD_PARTY.txt"
    File "${STAGE}\binaries.json"
    File "${STAGE}\TunnelLatch.exe"
    File "${STAGE}\tlservice.exe"
    File "${STAGE}\tlctl.exe"
    File "${STAGE}\tlrecover.exe"
    File "${STAGE}\tlprobe.exe"
    WriteUninstaller "$PLUGINSDIR\Uninstall.exe"
    !insertmacro UseWindowsModules
    nsExec::ExecToLog /OEM '"${PS}" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$PLUGINSDIR\Install.ps1" -InstallDir "$INSTDIR" -SetupVersion "${VERSION}" $StartupArg'
    Pop $0
    ${If} $0 != 0
    ${AndIf} $Installed != ""
        MessageBox MB_ICONSTOP "更新失败，请查看安装详情。详情中写有 restored 时已恢复原版本，否则请重新运行本安装程序。受保护的应用在此期间保持阻断。" /SD IDOK
        Abort
    ${ElseIf} $0 != 0
        MessageBox MB_ICONSTOP "安装失败，请查看安装详情。若提示回滚未完成，请先在 Windows 设置中卸载，再重新安装。" /SD IDOK
        Abort
    ${EndIf}
SectionEnd

Function LaunchInstalledApp
    ReadRegStr $0 HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\TunnelLatch" "RuntimeDirectory"
    StrCmp $0 "" +2
    Exec '"$0\TunnelLatch.exe"'
FunctionEnd

Function un.onInit
    SetRegView 64
    ReadRegStr $0 HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\TunnelLatch" "RuntimeDirectory"
    StrCmp $0 "" missing
    StrCpy $INSTDIR $0
    IfFileExists "$INSTDIR\Uninstall.ps1" done missing
    missing:
        MessageBox MB_ICONSTOP "找不到已登记的卸载脚本，请检查安装目录。" /SD IDOK
        Abort
    done:
FunctionEnd

Section "Uninstall"
    SetOutPath "$WINDIR"
    !insertmacro UseWindowsModules
    nsExec::ExecToLog /OEM '"${PS}" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$INSTDIR\Uninstall.ps1" -RemoveProtection -InstallDir "$INSTDIR"'
    Pop $0
    ${If} $0 != 0
        MessageBox MB_ICONSTOP "卸载未完成，请查看详情。请确认已从托盘退出程序，处理提示的问题后再次卸载即可继续。" /SD IDOK
        Abort
    ${EndIf}
SectionEnd
