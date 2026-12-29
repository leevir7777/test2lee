package windows

import (
	"os"
	"strings"
	"testing"
)

// Static contract only. Never run setup, create shortcuts or open a registry key.
func TestSbxInstaller30EntryPoints(t *testing.T) {
	raw, err := os.ReadFile("Sbx.nsi")
	if err != nil {
		t.Fatal(err)
	}
	script := string(raw)
	main := sectionBody(t, script, "Section \"Lee Sandbox\" Main")
	remove := sectionBody(t, script, "Section \"Uninstall\"")
	for _, bad := range []string{"powershell", "nsExec::", "tasklist.exe", "RMDir /r", "File /r", "IDOK +2", "WriteReg", "DeleteReg", "CreateShortcut", "Delete \"$"} {
		if strings.Contains(strings.ToLower(script), strings.ToLower(bad)) {
			t.Errorf("unexpected action %q", bad)
		}
	}
	for _, token := range []string{
		`-ldflags "-s -w -H=windowsgui" -o "${SBX_HELPER}.exe" ./sbxfiles`,
		"InstallDirRegKey HKCU", "Function un.onInit", "$PreviousInstall != $INSTDIR",
		"StopSetup 25 PathText", "StopSetup 26 RegistryText", "StopSetup 28 IntegrationRestoreText",
		"StopSetup 29 PreviousText", "StopSetup 30 MismatchText", "StopSetup 31 ShortcutText", "StopSetup 32 TemplateText",
		"GetModuleFileNameW", "StopSetup 27 RemovalIncompleteText",
		`lee-setup-files.exe" uninstall "$INSTDIR" "${VERSION}" "=$PreviousInstall" "0" "0" "$2" "${SBX_SCOPE}" "${SBX_ROOT}"' $0`,
		`lee-setup-files.exe" install "$INSTDIR" "${VERSION}" "=$PreviousInstall" "$DesktopShortcut" "$AddToPath" "$3" "${SBX_SCOPE}" "${SBX_ROOT}" "$CleanPrevious"' $0`,
		`LangString KeepPreviousText ${LANG_ENGLISH}`, `LangString KeepPreviousText ${LANG_SIMPCHINESE}`,
		`LangString KeepPreviousHelp ${LANG_ENGLISH}`, `LangString KeepPreviousHelp ${LANG_SIMPCHINESE}`,
		"WriteUninstaller \"$PLUGINSDIR\\payload\\Uninstall.exe\"",
		"IShellLink::SetWorkingDirectory", "SLDF_FORCE_NO_LINKTRACK", "SLDF_DISABLE_LINK_PATH_TRACKING",
		"IShellLink::SetPath", "$INSTDIR\\${TARGET}", "$PLUGINSDIR\\${OUTPUT}.lnk",
		"SBX_SCOPE \"test-${LEE_TEST_ID}\"", "SBX_ROOT \"${LEE_TEST_ROOT}\"",
	} {
		if !strings.Contains(script, token) {
			t.Errorf("missing NSIS contract %q", token)
		}
	}
	for _, name := range []string{"LeeSandbox.exe", "sandbox.exe", "sandbox.cmd", "claude-sandbox.cmd", "LICENSE.txt", "build-info.json", "update-manifest.json", "runtime-assets\\manifest.json", "runtime-assets\\guestd-linux-amd64", "runtime-assets\\sbx-guestd.service", "runtime-assets\\mihomo-windows-amd64.exe", "runtime-assets\\sing-box-windows-amd64.exe", "runtime-assets\\xray-windows-amd64.exe"} {
		if strings.Count(main, "\"${APP_DIR}\\"+name+"\"") != 1 {
			t.Errorf("missing or duplicate payload: %s", name)
		}
	}
	if strings.Contains(remove, `Delete "$INSTDIR`) || strings.Contains(remove, `RMDir "$INSTDIR`) {
		t.Error("uninstall must not delete unchecked names after the file helper releases its handles")
	}
	assertOrder := func(section string, tokens ...string) {
		t.Helper()
		for _, token := range tokens {
			n := strings.Index(section, token)
			if n < 0 {
				t.Fatalf("missing or out of order: %s", token)
			}
			section = section[n+len(token):]
		}
	}
	assertOrder(main, "InitPluginsDir", "WriteUninstaller", "!insertmacro ShellTemplate app LeeSandbox.exe", "!insertmacro ShellTemplate remove Uninstall.exe", "!insertmacro RunFileHelper install")
	assertOrder(remove, "InitPluginsDir", "!insertmacro RunFileHelper uninstall")
	// Silent installs skip the options page. Only show the opt-out on an
	// in-place upgrade, and remember it across Back / Next navigation.
	assertOrder(script, "Function .onInit", "StrCpy $CleanPrevious 1", "FunctionEnd",
		"Function OptionsPage", `StrCpy $KeepPreviousControl ""`,
		`${If} $PreviousInstall != ""`, `${AndIf} $PreviousInstall == $INSTDIR`,
		"${NSD_CreateCheckbox}", "$(KeepPreviousText)", "Pop $KeepPreviousControl",
		"${If} $CleanPrevious == 0", "${NSD_Check} $KeepPreviousControl", "$(KeepPreviousHelp)",
		"${NSD_OnBack} OptionsLeave", "nsDialogs::Show", "FunctionEnd",
		"Function OptionsLeave", `${If} $KeepPreviousControl != ""`,
		"${NSD_GetState} $KeepPreviousControl $0", "${If} $0 == ${BST_CHECKED}",
		"StrCpy $CleanPrevious 0", "${Else}", "StrCpy $CleanPrevious 1", "FunctionEnd")
}
