; Sbx.nsi is the per-user installer of the Lee Sandbox workbench (the sbx
; package and its desktop window). It follows Cage.nsi's conventions: a
; Unicode, non-administrative install into %LOCALAPPDATA%\Programs\LeeSandbox,
; a start menu and an optional desktop shortcut, an uninstaller and the
; Uninstall registry key. It installs the dist/LeeSandbox folder that
; scripts/build-sbx.sh produces.
;
;   makensis -DAPP_DIR=<dist/LeeSandbox> -DVERSION=<version> \
;             -DVERSION_NUMERIC=<x.x.x.x> -DOUTPUT_FILE=<setup.exe> packaging/windows/Sbx.nsi

Unicode true
RequestExecutionLevel user
SetCompressor zlib
ManifestDPIAware true
ManifestSupportedOS all

!include MUI2.nsh
!include LogicLib.nsh
!include FileFunc.nsh
!include nsDialogs.nsh
!include Win\COM.nsh
!include x64.nsh
!include WinVer.nsh


!ifndef APP_DIR
  !error "APP_DIR is required"
!endif
!ifndef VERSION
  !error "VERSION is required"
!endif
!ifndef VERSION_NUMERIC
  !error "VERSION_NUMERIC is required"
!endif
!ifndef OUTPUT_FILE
  !error "OUTPUT_FILE is required"
!endif

!define APP_ID "io.github.leevir7777.lee-sandbox"
!ifdef LEE_TEST_ROOT
  !ifndef LEE_TEST_ID
    !error "LEE_TEST_ID required"
  !endif
  !define UNINSTALL_KEY "Software\LeeSandboxTests\${LEE_TEST_ID}\Uninstall"
  !define SBX_SCOPE "test-${LEE_TEST_ID}"
  !define SBX_ROOT "${LEE_TEST_ROOT}"
  !define SBX_LOCAL "${LEE_TEST_ROOT}\local"
  !define SBX_ROAM "${LEE_TEST_ROOT}\roam"
  !define SETUP_MUTEX "LeeSandbox-Test-${LEE_TEST_ID}"
!else
  !define UNINSTALL_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\LeeSandbox"
  !define SBX_SCOPE "user"
  !define SBX_ROOT "-"
  !define SBX_LOCAL "$LOCALAPPDATA"
  !define SBX_ROAM "$APPDATA"
  !define SETUP_MUTEX "LeeSandbox-Installer-Mutex"
!endif

Name "LeeSandbox ${VERSION}"
OutFile "${OUTPUT_FILE}"
InstallDir "${SBX_LOCAL}\Programs\LeeSandbox"
InstallDirRegKey HKCU "${UNINSTALL_KEY}" "InstallLocation"
VIProductVersion "${VERSION_NUMERIC}"
VIAddVersionKey /LANG=1033 "ProductName" "LeeSandbox"
VIAddVersionKey /LANG=1033 "ProductVersion" "${VERSION}"
VIAddVersionKey /LANG=1033 "FileVersion" "${VERSION}"
VIAddVersionKey /LANG=1033 "FileDescription" "LeeSandbox Windows Installer"
VIAddVersionKey /LANG=1033 "LegalCopyright" "LeeSandbox contributors"

!define LEE_ICON "LeeSandbox.ico"
!define MUI_ICON "${LEE_ICON}"
!define MUI_UNICON "${LEE_ICON}"

!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_RUN "$INSTDIR\LeeSandbox.exe"
!define MUI_FINISHPAGE_RUN_NOTCHECKED
!define MUI_FINISHPAGE_TEXT "Lee Sandbox 已安装。首次启动会检查 WSL2 和运行所需的文件。"
!define MUI_PAGE_CUSTOMFUNCTION_SHOW LeeWelcomeIcon
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE "${APP_DIR}/LICENSE.txt"
!insertmacro MUI_PAGE_DIRECTORY
Page custom OptionsPage OptionsLeave
!insertmacro MUI_PAGE_INSTFILES
!define MUI_PAGE_CUSTOMFUNCTION_SHOW LeeFinishIcon
!insertmacro MUI_PAGE_FINISH
!ifndef LEE_TEST_ROOT
  !define MUI_PAGE_CUSTOMFUNCTION_SHOW un.NetworkServiceNotice
!endif
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"
!insertmacro MUI_LANGUAGE "SimpChinese"

Var DesktopShortcut
Var AddToPath
Var CleanPrevious
Var KeepPreviousControl
Var PreviousInstall
Var PreviousDesktop
Var PreviousPathOwner
Var RecoveryPath

; Use the same embedded, DPI-aware icon as the title bar in place of the
; stock wizard picture. Resource 103 is NSIS's installer icon group.
!macro LeeWizardIcon PAGE
Function Lee${PAGE}Icon
  ShowWindow $mui.${PAGE}Page.Image ${SW_HIDE}
  ${NSD_CreateIcon} 23u 64u 63u 63u ""
  Pop $0
  SetCtlColors $0 "" "${MUI_BGCOLOR}"
  LoadAndSetImage /EXERESOURCE /RESIZETOFIT "$0" ${IMAGE_ICON} ${LR_SHARED} 103 $1
FunctionEnd
!macroend
!insertmacro LeeWizardIcon Welcome
!insertmacro LeeWizardIcon Finish

LangString OptionsTitle ${LANG_ENGLISH} "Installation options"
LangString OptionsTitle ${LANG_SIMPCHINESE} "安装选项"
LangString DesktopShortcutText ${LANG_ENGLISH} "Create a desktop shortcut"
LangString DesktopShortcutText ${LANG_SIMPCHINESE} "创建桌面快捷方式"
LangString AddToPathText ${LANG_ENGLISH} "Add the install directory to PATH (sandbox.cmd)"
LangString AddToPathText ${LANG_SIMPCHINESE} "把安装目录加入 PATH（可用 sandbox.cmd）"
LangString KeepPreviousText ${LANG_ENGLISH} "Keep a backup of the previous version"
LangString KeepPreviousText ${LANG_SIMPCHINESE} "保留上一版程序备份"
LangString KeepPreviousHelp ${LANG_ENGLISH} "By default, setup removes only the program files it replaces, and only if it verifies they are unchanged. Your data and earlier backups are kept."
LangString KeepPreviousHelp ${LANG_SIMPCHINESE} "默认仅在安装成功后清理本次替换且确认未修改的旧版程序。用户数据和以往备份都会保留。"
LangString UninstallText ${LANG_ENGLISH} "Uninstall LeeSandbox"
LangString UninstallText ${LANG_SIMPCHINESE} "卸载 LeeSandbox"
LangString NetworkNotice ${LANG_ENGLISH} "Uninstalling Lee Sandbox will leave its WSL network service installed.$\r$\n$\r$\nTo remove the service first, cancel here and open Lee Sandbox → Settings → WSL network repair service → Remove service."
LangString NetworkNotice ${LANG_SIMPCHINESE} "继续卸载 Lee Sandbox 将保留此工作台的 WSL 网络修复服务。$\r$\n$\r$\n如需同时清理，请先取消卸载，在 Lee Sandbox 的「设置 → WSL 网络修复服务」中选择「移除服务」，再卸载工作台。"
LangString LockedText ${LANG_ENGLISH} "Close Lee Sandbox, its CLI and the active proxy cores before continuing. Check file permissions if the problem persists."
LangString LockedText ${LANG_SIMPCHINESE} "请先关闭 Lee Sandbox、命令行和正在使用本目录的代理内核。若仍然失败，请检查文件权限。"
LangString UnsafeText ${LANG_ENGLISH} "This directory is redirected or contains unrelated files. Choose a dedicated installation folder."
LangString UnsafeText ${LANG_SIMPCHINESE} "目录被重定向或包含其他文件。请选择 Lee Sandbox 专用安装目录。"
LangString FailedText ${LANG_ENGLISH} "File validation or replacement failed. Check the package and disk space. Modified files are preserved."
LangString FailedText ${LANG_SIMPCHINESE} "程序文件校验或替换失败，请检查安装包和磁盘空间。已修改的文件会保留。"
LangString RemovalIncompleteText ${LANG_ENGLISH} "Removal could not be confirmed. Some program files may have been removed. Preserve the remaining files, check the drive and reinstall Lee Sandbox in a dedicated empty folder."
LangString RemovalIncompleteText ${LANG_SIMPCHINESE} "无法确认卸载结果，部分程序文件可能已经移除。请保留剩余文件，检查磁盘后选择专用空目录重新安装 Lee Sandbox。"
LangString RestoreText ${LANG_ENGLISH} "Automatic restore failed. Keep the previous installation for recovery.$\r$\n$RecoveryPath"
LangString RestoreText ${LANG_SIMPCHINESE} "自动还原失败，请保留下列原程序目录以便恢复。$\r$\n$RecoveryPath"
LangString BackupText ${LANG_ENGLISH} "Previous program files remain at $RecoveryPath. Verify their integrity before restoring."
LangString BackupText ${LANG_SIMPCHINESE} "旧版程序文件保留在 $RecoveryPath。恢复前请核对完整性。"
LangString RegistryText ${LANG_ENGLISH} "Could not read or update the installation record for this Windows user (26). Check write permissions and retry using the original account."
LangString RegistryText ${LANG_SIMPCHINESE} "无法读写当前用户的安装记录（26）。请使用原安装时的 Windows 账户，并检查权限后重试。"
LangString PreviousText ${LANG_ENGLISH} "Could not read the previous installation or its version (29). Check the original folder.$\r$\n$PreviousInstall"
LangString PreviousText ${LANG_SIMPCHINESE} "无法读取原安装目录或版本信息（29）。请检查下方目录是否存在且可读。$\r$\n$PreviousInstall"
LangString MismatchText ${LANG_ENGLISH} "The registered version, folder or uninstall command does not match the previous installation (30). Check the original installation.$\r$\n$PreviousInstall"
LangString MismatchText ${LANG_SIMPCHINESE} "版本、目录或卸载信息与原安装记录不一致（30）。请核对原安装位置。$\r$\n$PreviousInstall"
LangString ShortcutText ${LANG_ENGLISH} "A desktop or Start menu shortcut or its ownership record could not be updated (31). Retry in the original folder and check shortcut permissions."
LangString ShortcutText ${LANG_SIMPCHINESE} "无法更新桌面或开始菜单快捷方式及其归属记录（31）。请使用原安装目录并检查快捷方式权限。"
LangString TemplateText ${LANG_ENGLISH} "Windows could not prepare shortcut files (32). Check access to the temporary folder."
LangString TemplateText ${LANG_SIMPCHINESE} "Windows 无法生成安装所需的快捷方式（32）。请检查临时目录的读写权限。"
LangString IntegrationRestoreText ${LANG_ENGLISH} "Some settings changed or could not be restored. Check the Lee Sandbox registration, PATH and shortcuts before retrying. Retain any previous installation backup."
LangString IntegrationRestoreText ${LANG_SIMPCHINESE} "部分设置已被更改或无法还原。重试前请核对 Lee Sandbox 安装记录、PATH 和快捷方式，并保留已有的安装备份。"
LangString PreservedText ${LANG_ENGLISH} "Kept unverified existing shortcuts. Check their targets before use."
LangString PreservedText ${LANG_SIMPCHINESE} "未能确认归属的已有快捷方式已保留，使用前请核对指向的程序。"
LangString StaleText ${LANG_ENGLISH} "This is not the registered installation. Use the current Lee Sandbox uninstaller."
LangString StaleText ${LANG_SIMPCHINESE} "此目录与当前安装记录不一致。请使用当前 Lee Sandbox 的卸载程序。"
LangString PathText ${LANG_ENGLISH} "The user PATH cannot be updated safely. Review its length and permissions, then retry."
LangString PathText ${LANG_SIMPCHINESE} "无法安全更新用户 PATH。请检查长度和读写权限后重试。"

!macro StopSetup CODE TEXT
  SetErrorLevel ${CODE}
  MessageBox MB_ICONSTOP|MB_OK "$(${TEXT})" /SD IDOK
  Abort
!macroend

!macro SetupMutex
  System::Call 'kernel32::CreateMutexW(p 0, i 0, w "${SETUP_MUTEX}") p .r1 ?e'
  Pop $0
  ${If} $1 == 0
  ${OrIf} $0 == 183
    !insertmacro StopSetup 20 LockedText
  ${EndIf}
!macroend

Function .onInit
  !insertmacro SetupMutex
  ; InstallDirRegKey already honours /D, including an explicit default path.
  ReadRegStr $PreviousInstall HKCU "${UNINSTALL_KEY}" "InstallLocation"
  ReadRegDWORD $PreviousDesktop HKCU "${UNINSTALL_KEY}" "DesktopShortcut"
  ReadRegDWORD $PreviousPathOwner HKCU "${UNINSTALL_KEY}" "AddToPath"
  StrCpy $DesktopShortcut 1
  StrCpy $AddToPath 1
  ; Silent installs skip OptionsPage. The helper verifies eligibility.
  StrCpy $CleanPrevious 1
  ${If} $PreviousInstall != ""
    ${If} $PreviousDesktop == 0
      StrCpy $DesktopShortcut 0
    ${EndIf}
    ${If} $PreviousPathOwner == 0
      StrCpy $AddToPath 0
    ${EndIf}
  ${EndIf}
FunctionEnd

Function un.onInit
  !insertmacro SetupMutex
  ReadRegStr $PreviousInstall HKCU "${UNINSTALL_KEY}" "InstallLocation"
  ${If} $PreviousInstall == ""
  ${OrIf} $PreviousInstall != $INSTDIR
    !insertmacro StopSetup 24 StaleText
  ${EndIf}
  ReadRegDWORD $PreviousDesktop HKCU "${UNINSTALL_KEY}" "DesktopShortcut"
  ReadRegDWORD $PreviousPathOwner HKCU "${UNINSTALL_KEY}" "AddToPath"
FunctionEnd

!macro ShellTemplate OUTPUT TARGET
  ; Prepare private shell-link data only. Disable tracking of the old file
  ; object so an upgrade cannot follow the previous copy into the backup.
  StrCpy $9 1
  !insertmacro ComHlpr_CreateInProcInstance ${CLSID_ShellLink} ${IID_IShellLink} r0 ""
  ${If} $0 P<> 0
    ${IShellLink::SetPath} $0 '("$INSTDIR\${TARGET}").r1'
    ${IShellLink::SetWorkingDirectory} $0 '("$INSTDIR").r2'
    ${If} $1 = 0
    ${AndIf} $2 = 0
      StrCpy $1 0
      ${IUnknown::QueryInterface} $0 '("${IID_IShellLinkDataList}",.r1)'
      ${If} $1 P<> 0
        ${IShellLinkDataList::GetFlags} $1 '(.r2).r3'
        ${If} $3 = 0
          IntOp $2 $2 | ${SLDF_FORCE_NO_LINKTRACK}
          IntOp $2 $2 | ${SLDF_DISABLE_LINK_PATH_TRACKING}
          ${IShellLinkDataList::SetFlags} $1 '($2).r3'
        ${EndIf}
        ${IUnknown::Release} $1 ""
        ${If} $3 = 0
          StrCpy $1 0
          ${IUnknown::QueryInterface} $0 '("${IID_IPersistFile}",.r1)'
          ${If} $1 P<> 0
            ${IPersistFile::Save} $1 '("$PLUGINSDIR\${OUTPUT}.lnk",1).r9'
            ${IUnknown::Release} $1 ""
          ${EndIf}
        ${EndIf}
      ${EndIf}
    ${EndIf}
    ${IUnknown::Release} $0 ""
  ${EndIf}
  ${If} $9 != 0
    !insertmacro StopSetup 32 TemplateText
  ${EndIf}
!macroend

; The helper is built on the packaging host. No interpreter is installed or
; started on the user's machine. This private helper has no interactive
; console. ExecWait still returns its exit code to the localized messages.
!tempfile SBX_HELPER
!execute 'go.exe build -buildvcs=false -trimpath -ldflags "-s -w -H=windowsgui" -o "${SBX_HELPER}.exe" ./sbxfiles' = 0
!ifndef LEE_TEST_ROOT
; Only the interactive confirmation page uses this read-only query. Failed
; or unrelated checks leave the normal confirmation and controls unchanged.
Function un.NetworkServiceNotice
  InitPluginsDir
  SetOutPath "$PLUGINSDIR"
  File /oname=lee-setup-files.exe "${SBX_HELPER}.exe"
  ClearErrors
  ExecWait '"$PLUGINSDIR\lee-setup-files.exe" network-notice "$INSTDIR"' $0
  ${IfNot} ${Errors}
  ${AndIf} $0 == 33
    SendMessage $mui.UnConfirmPage.Text ${WM_SETTEXT} 0 "STR:$(NetworkNotice)"
  ${EndIf}
  ClearErrors
FunctionEnd
!endif

!macro RunFileHelper ACTION
  SetOutPath "$PLUGINSDIR"
  File /oname=lee-setup-files.exe "${SBX_HELPER}.exe"
  ClearErrors
  !if "${ACTION}" == "uninstall"
    ; Use the actual running NSIS copy even when the shell reports the
    ; original path. The uninstaller itself is absent from release manifests.
    System::Call 'kernel32::GetModuleFileNameW(p 0, w .r2, i ${NSIS_MAX_STRLEN}) i .r1'
    ${If} $1 == 0
    ${OrIf} $1 >= ${NSIS_MAX_STRLEN}
      !insertmacro StopSetup 23 FailedText
    ${EndIf}
    ClearErrors
    ExecWait '"$PLUGINSDIR\lee-setup-files.exe" uninstall "$INSTDIR" "${VERSION}" "=$PreviousInstall" "0" "0" "$2" "${SBX_SCOPE}" "${SBX_ROOT}"' $0
  !else
    StrCpy $3 "en"
    ${If} $LANGUAGE == ${LANG_SIMPCHINESE}
      StrCpy $3 "zh"
    ${EndIf}
    ExecWait '"$PLUGINSDIR\lee-setup-files.exe" install "$INSTDIR" "${VERSION}" "=$PreviousInstall" "$DesktopShortcut" "$AddToPath" "$3" "${SBX_SCOPE}" "${SBX_ROOT}" "$CleanPrevious"' $0
  !endif
  ${If} ${Errors}
    !insertmacro StopSetup 23 FailedText
  ${EndIf}
  StrCpy $RecoveryPath "$INSTDIR\..\.lee-setup-*\previous"
  ${If} ${FileExists} "$PLUGINSDIR\previous-path.txt"
    FileOpen $1 "$PLUGINSDIR\previous-path.txt" r
    FileReadUTF16LE $1 $2
    FileClose $1
    ${If} $2 != ""
      StrCpy $RecoveryPath $2
      DetailPrint "$(BackupText)"
    ${EndIf}
    ClearErrors
  ${EndIf}
  ${If} $0 == 20
    !insertmacro StopSetup 20 LockedText
  ${ElseIf} $0 == 21
    !insertmacro StopSetup 21 UnsafeText
  ${ElseIf} $0 == 22
    !insertmacro StopSetup 22 RestoreText
  ${ElseIf} $0 == 25
    !insertmacro StopSetup 25 PathText
  ${ElseIf} $0 == 26
    !insertmacro StopSetup 26 RegistryText
  ${ElseIf} $0 == 29
    !insertmacro StopSetup 29 PreviousText
  ${ElseIf} $0 == 30
    !insertmacro StopSetup 30 MismatchText
  ${ElseIf} $0 == 31
    !insertmacro StopSetup 31 ShortcutText
  ${ElseIf} $0 == 32
    !insertmacro StopSetup 32 TemplateText
  ${ElseIf} $0 == 28
    !insertmacro StopSetup 28 IntegrationRestoreText
  ${ElseIf} $0 == 27
    !insertmacro StopSetup 27 RemovalIncompleteText
  ${ElseIf} $0 != 0
    !insertmacro StopSetup 23 FailedText
  ${EndIf}
  ${If} ${FileExists} "$PLUGINSDIR\preserved-links"
    DetailPrint "$(PreservedText)"
  ${EndIf}
  !ifndef LEE_TEST_ROOT
    SendMessage ${HWND_BROADCAST} ${WM_SETTINGCHANGE} 0 "STR:Environment" /TIMEOUT=3000
  !endif
!macroend

Function OptionsPage
  !insertmacro MUI_HEADER_TEXT "$(OptionsTitle)" ""
  nsDialogs::Create 1018
  Pop $0
  ${NSD_CreateCheckbox} 0 0 100% 24u "$(DesktopShortcutText)"
  Pop $1
  ${NSD_SetState} $1 $DesktopShortcut
  ${NSD_CreateCheckbox} 0 30u 100% 24u "$(AddToPathText)"
  Pop $2
  ${NSD_SetState} $2 $AddToPath
  ${NSD_AddStyle} $1 ${WS_GROUP}
  StrCpy $KeepPreviousControl ""
  ${If} $PreviousInstall != ""
  ${AndIf} $PreviousInstall == $INSTDIR
    ${NSD_CreateCheckbox} 0 60u 100% 24u "$(KeepPreviousText)"
    Pop $KeepPreviousControl
    ${If} $CleanPrevious == 0
      ${NSD_Check} $KeepPreviousControl
    ${EndIf}
    ${NSD_CreateLabel} 12u 84u 95% 44u "$(KeepPreviousHelp)"
    Pop $0
  ${EndIf}
  ${NSD_OnBack} OptionsLeave
  nsDialogs::Show
FunctionEnd

Function OptionsLeave
  ${NSD_GetState} $1 $DesktopShortcut
  ${NSD_GetState} $2 $AddToPath
  ${If} $KeepPreviousControl != ""
    ${NSD_GetState} $KeepPreviousControl $0
    ${If} $0 == ${BST_CHECKED}
      StrCpy $CleanPrevious 0
    ${Else}
      StrCpy $CleanPrevious 1
    ${EndIf}
  ${EndIf}
FunctionEnd

Section "Lee Sandbox" Main
  ${If} $INSTDIR == "${SBX_LOCAL}\LeeSandbox"
  ${OrIf} $INSTDIR == "${SBX_ROAM}\lee-sandbox"
    !insertmacro StopSetup 21 UnsafeText
  ${EndIf}
  ; Only the exact Lee payload and its new uninstaller can reach the target.
  ; The helper stages and verifies both manifests before swapping directories.
  InitPluginsDir
  ClearErrors
  SetOutPath "$PLUGINSDIR\payload"
  File "${APP_DIR}\LeeSandbox.exe"
  File "${APP_DIR}\sandbox.exe"
  File "${APP_DIR}\sandbox.cmd"
  File "${APP_DIR}\claude-sandbox.cmd"
  File "${APP_DIR}\LICENSE.txt"
  File "${APP_DIR}\build-info.json"
  File "${APP_DIR}\update-manifest.json"
  WriteUninstaller "$PLUGINSDIR\payload\Uninstall.exe"
  SetOutPath "$PLUGINSDIR\payload\runtime-assets"
  File "${APP_DIR}\runtime-assets\manifest.json"
  File "${APP_DIR}\runtime-assets\guestd-linux-amd64"
  File "${APP_DIR}\runtime-assets\sbx-guestd.service"
  File /nonfatal "${APP_DIR}\runtime-assets\mihomo-windows-amd64.exe"
  File "${APP_DIR}\runtime-assets\sing-box-windows-amd64.exe"
  File "${APP_DIR}\runtime-assets\xray-windows-amd64.exe"
  ${If} ${Errors}
    !insertmacro StopSetup 23 FailedText
  ${EndIf}
  !insertmacro ShellTemplate app LeeSandbox.exe
  !insertmacro ShellTemplate remove Uninstall.exe
  !insertmacro RunFileHelper install
SectionEnd

Section "Uninstall"
  ; The helper verifies the running uninstaller and all program files, then
  ; changes integration before marking any program handle for deletion.
  InitPluginsDir
  !insertmacro RunFileHelper uninstall
SectionEnd

!delfile "${SBX_HELPER}.exe"
!delfile "${SBX_HELPER}"
