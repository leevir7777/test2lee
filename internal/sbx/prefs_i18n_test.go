package sbx

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestI18nResources(t *testing.T) {
	if got := NormalizeLang("en"); got != "en-US" {
		t.Fatalf("en normalize = %q", got)
	}
	if got := NormalizeLang("zh_CN"); got != "zh-CN" {
		t.Fatalf("zh_CN normalize = %q", got)
	}
	if got := NormalizeLang("fr-FR"); got != "zh-CN" {
		t.Fatalf("unknown lang should fall back to zh-CN, got %q", got)
	}
	if Translate("en-US", "settings.save") != "Save" {
		t.Fatalf("en translation missing: %q", Translate("en-US", "settings.save"))
	}
	if Translate("zh-CN", "settings.save") != "保存设置" {
		t.Fatalf("zh translation wrong: %q", Translate("zh-CN", "settings.save"))
	}
	// Missing key falls back to zh-CN, then to the key itself.
	if Translate("en-US", "settings.nonexistent") != "settings.nonexistent" {
		t.Fatalf("missing key should return key, got %q", Translate("en-US", "settings.nonexistent"))
	}
	res := i18nResourceFor("en")
	if res.Lang != "en-US" || len(res.Strings) < 20 {
		t.Fatalf("resource bundle incomplete: %+v", res)
	}
}

func TestStartupCommandRequiresExecutable(t *testing.T) {
	if _, err := startupCommand(true, ""); err == nil {
		t.Fatal("enabled without command")
	}
}

func TestAutostartValueMatches(t *testing.T) {
	exe := `C:\Users\a\LeeSandbox.exe`
	cases := []struct {
		raw  string
		want bool
	}{
		{`"C:\Users\a\LeeSandbox.exe"`, true},
		{`C:\Users\a\LeeSandbox.exe`, true},
		{`  "c:\users\a\leesandbox.exe"  `, true},
		{`C:\Other\LeeSandbox.exe`, false},
		{``, false},
	}
	for _, c := range cases {
		if got := autostartValueMatches(c.raw, exe); got != c.want {
			t.Fatalf("match(%q)=%v want %v", c.raw, got, c.want)
		}
	}
}

func fakeStartup(t *testing.T, entry startupAccess) {
	t.Helper()
	old := startupEntry
	startupEntry = entry
	t.Cleanup(func() { startupEntry = old })
}

func TestApplyWindowsAutostartVerify(t *testing.T) {
	exe := `C:\Users\文件夹\空 格\LeeSandbox.exe`
	for _, tt := range []struct {
		name     string
		enabled  bool
		mismatch bool
	}{
		{"enable success verified", true, false},
		{"enable write but verify mismatch", true, true},
		{"disable absent is idempotent", false, false},
		{"disable still present fails", false, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			value := ""
			reads := 0
			fakeStartup(t, startupAccess{
				write: func(raw string) error { value = raw; return nil },
				read: func() (string, error) {
					reads++
					if tt.mismatch {
						return "unexpected", nil
					}
					return value, nil
				},
			})
			desired, err := startupCommand(tt.enabled, exe)
			if err != nil {
				t.Fatal(err)
			}
			err = setStartupEntry(desired)
			if (err != nil) != tt.mismatch || reads != 1 {
				t.Fatalf("verification mismatch: %v, %d reads", err, reads)
			}
			if tt.enabled && value != "\""+exe+"\"" || !tt.enabled && value != "" {
				t.Fatal("wrong enabled/disabled state or Unicode path not preserved")
			}
		})
	}
}

func TestUpdatePrefsAutostartFailureDoesNotPersist(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("registry write path is Windows-only")
	}
	svc := newFeatureService(t)
	fakeStartup(t, startupAccess{
		write: func(raw string) error { return nil },
		read:  func() (string, error) { return "wrong executable", nil },
	})
	before := svc.Prefs()
	_, err := svc.UpdatePrefs(Prefs{
		CloseBehavior: "tray", Language: "en-US", Theme: "dark",
		LaunchAtLogin: true, ConfirmDestructive: true,
	})
	if err == nil {
		t.Fatal("expected autostart verification failure")
	}
	after := svc.Prefs()
	if after.Language != before.Language || after.Theme != before.Theme || after.CloseBehavior != before.CloseBehavior {
		t.Fatalf("failed update must not persist partial prefs: before=%+v after=%+v", before, after)
	}
}

func TestDesktopSettingsMirrorWritten(t *testing.T) {
	svc := newFeatureService(t)
	// This update has no startup request and must not touch the host registry.
	if _, err := svc.UpdatePrefs(Prefs{CloseBehavior: "exit", Language: "en-US", Theme: "dark", ConfirmDestructive: true}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(svc.Paths.Local, desktopSettingsFile))
	if err != nil {
		t.Fatalf("mirror not written: %v", err)
	}
	var m desktopSettingsMirror
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	if m.CloseBehavior != "exit" || m.Language != "en-US" || m.Theme != "dark" {
		t.Fatalf("mirror content wrong: %+v", m)
	}
}

func TestPrefsViewReportsMismatchAndShellCapability(t *testing.T) {
	svc := newFeatureService(t)
	view := svc.PrefsWithInfo()
	if view.Languages[0] != "zh-CN" {
		t.Fatalf("languages not exposed: %v", view.Languages)
	}
	// The native shell now reads desktop-settings.json and honors ask/tray/exit.
	if !view.CloseBehaviorSupported {
		t.Fatal("close_behavior should be reported consumed by the desktop shell")
	}
	if view.TraySupported != (runtime.GOOS == "windows") {
		t.Fatalf("tray capability mismatch: %v", view.TraySupported)
	}
	// Configured vs effective are independent booleans; no panic and the
	// mismatch flag is a real comparison.
	_ = view.AutostartConfigured
	_ = view.LaunchAtLogin
	if view.AutostartMismatch != (view.AutostartConfigured != view.LaunchAtLogin || !view.LaunchAtLogin && view.AutostartValue != "") {
		t.Fatal("mismatch flag inconsistent")
	}
	if !strings.Contains(view.AutoStartEntry, "CurrentVersion\\Run") {
		t.Fatalf("autostart entry wrong: %q", view.AutoStartEntry)
	}
}
