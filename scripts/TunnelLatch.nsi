Unicode true
RequestExecutionLevel admin
ManifestSupportedOS all
SetCompressor /SOLID lzma
!include "MUI2.nsh"
!include "nsDialogs.nsh"
!include "x64.nsh"
!include "WinVer.nsh"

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

!define MUI_DIRECTORYPAGE_TEXT_TOP "请选择本机固定磁盘上的专用空目录。配置和日志会保存在该目录中。若普通权限的程序可以修改上级目录，请选择系统盘上的新路径。安装器会在此创建指向 Program Files 下受保护目录的联接。"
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
        MessageBox MB_ICONSTOP "检测到已有安装，请先备份配置并卸载旧版本。" /SD IDOK
        Abort
    ${EndIf}
FunctionEnd

Function Options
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

Function OptionsLeave
    StrCpy $StartupArg ""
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
