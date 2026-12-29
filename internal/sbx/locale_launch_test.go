package sbx

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestSandboxLocalePropagation(t *testing.T) {
	for _, tc := range []struct{ input, full, language, tag, accept string }{
		{"en-US", "en_US.UTF-8", "en_US:en", "en-US", "en-US,en"},
		{"en_US.UTF-8", "en_US.UTF-8", "en_US:en", "en-US", "en-US,en"},
		{"en-GB", "en_GB.UTF-8", "en_GB:en", "en-GB", "en-GB,en"},
		{"C.UTF-8", "C.UTF-8", "C", "en-US", "en-US,en"},
		{"zh-CN", "zh_CN.UTF-8", "zh_CN:zh", "zh-CN", "zh-CN,zh"},
		{"zh_TW.utf8", "zh_TW.UTF-8", "zh_TW:zh", "zh-TW", "zh-TW,zh"},
		{"ja-jp", "ja_JP.UTF-8", "ja_JP:ja", "ja-JP", "ja-JP,ja"},
		{"en", "en.UTF-8", "en", "en-US", "en-US,en"},
		{"zh", "zh.UTF-8", "zh", "zh-CN", "zh-CN,zh"},
		{"ja", "ja.UTF-8", "ja", "ja-JP", "ja-JP,ja"},
		{"fr", "fr.UTF-8", "fr", "fr", "fr"},
	} {
		t.Run(tc.input, func(t *testing.T) {
			sb := NewSandbox("locale")
			if _, err := applySettingsPatch(sb, SettingsPatch{Locale: &tc.input}); err != nil {
				t.Fatal(err)
			}
			guest := guestLocaleEnvironment(sb)
			full, language := desktopPOSIXLocale(sb.Locale)
			if sb.Locale != tc.full || guest["LANG"] != tc.full || guest["LC_ALL"] != tc.full ||
				guest["LANGUAGE"] != tc.language || full != tc.full || language != tc.language {
				t.Fatalf("stored=%s guest=%v Desktop=%s,%s", sb.Locale, guest, full, language)
			}
			tag, accept := browserLanguage(sb.Locale)
			cfg := guardRuntimeConfigFor("123", sb.Locale, sb.Timezone, fingerprintDevice{})
			if tag != tc.tag || accept != tc.accept || cfg.Language != tc.tag || strings.Join(cfg.Languages, ",") != tc.accept {
				t.Fatalf("browser tag=%s accept=%s runtime=%v", tag, accept, cfg.Languages)
			}
			args := buildFingerprintArgs("test", "profile", 9111, rc7WantProxy, rc7WantSeed, &Engine{}, tag, accept, sb.Timezone)
			newWindow := newWindowBrowserArgs("profile", rc7WantProxy, tag, accept, rc7WantSeed, sb.Timezone)
			for _, cmd := range [][]string{args, newWindow} {
				if !slices.Contains(cmd, "--lang="+tc.tag) || !slices.Contains(cmd, "--accept-lang="+tc.accept) {
					t.Fatalf("incorrect language switches for %q", tc.input)
				}
			}
		})
	}
}

func TestBrowserLocaleReplacesStalePreferences(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "Default"), 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "Default", "Preferences")
	old := `{"intl":{"accept_languages":"zh-CN,zh","selected_languages":"zh-CN,zh","other":true},"counter":9223372036854775807}`
	if err := os.WriteFile(path, []byte(old), 0600); err != nil {
		t.Fatal(err)
	}
	for _, accept := range []string{"en-US,en", "ja-JP,ja", "en-GB,en"} {
		if err := ensureBrowserPreferences(dir, filepath.Join(dir, "Downloads"), accept); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var cfg struct {
			Intl    map[string]any
			Counter int64
		}
		if err := json.Unmarshal(data, &cfg); err != nil {
			t.Fatal(err)
		}
		if cfg.Intl["accept_languages"] != accept || cfg.Intl["selected_languages"] != accept ||
			cfg.Intl["other"] != true || cfg.Counter != 9223372036854775807 {
			t.Fatalf("after %s: %+v", accept, cfg)
		}
	}
}

func TestSandboxLocaleSaveReportsActualApplication(t *testing.T) {
	svc := rc7TestService(t)
	sb := rc7RunningSandbox(t, svc, "locale-test")
	var guestScript string
	svc.runtime.rootExecFn = func(_ *Sandbox, script string) (string, error) {
		guestScript = script
		return "", nil
	}
	// No browser has been launched. Private-pipe mode needs no listening
	// port, so the language must apply on next launch without a retry.
	result, err := svc.UpdateSettings(sb.ID, SettingsPatch{Locale: stringPtr("en-US")}, nil)
	if err != nil || result.LocaleApplication != "next_open" || result.Locale != "en_US.UTF-8" {
		t.Fatalf("running sandbox update: %q %q %v", result.LocaleApplication, result.Locale, err)
	}
	for _, required := range []string{"LANG='en_US.UTF-8'", "grep -Fq 'LEE_SSH_WELCOME'", sshWelcomeProfile(sb.ID)} {
		if !strings.Contains(guestScript, required) {
			t.Fatalf("live language update missing %q", required)
		}
	}
	if strings.Contains(guestScript, "ssh-keygen") || strings.Contains(guestScript, "restart ssh.socket") {
		t.Fatal("locale update must not restart SSH or replace keys")
	}
	sb.Status = StatusStopped
	if err := svc.Store.SaveSandbox(sb); err != nil {
		t.Fatal(err)
	}
	guestScript = ""
	result, err = svc.UpdateSettings(sb.ID, SettingsPatch{Locale: stringPtr("ja-JP")}, nil)
	if err != nil || result.LocaleApplication != "deferred" || result.Locale != "ja_JP.UTF-8" || guestScript != "" {
		t.Fatalf("stopped sandbox update: %q %q %v", result.LocaleApplication, result.Locale, err)
	}
}

func TestSandboxLocaleSavePreservesBrowser21(t *testing.T) {
	for _, tc := range []struct {
		name  string
		state int
		want  string
	}{
		{"live-before-debug-port", 1, "reopen_required"},
		{"unconfirmed", -1, "retry"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := rc7TestService(t)
			sb := rc7RunningSandbox(t, svc, "locale-save-21")
			svc.runtime.rootExecFn = func(*Sandbox, string) (string, error) { return "", nil }
			const pid = 2112345
			writeBrowserPIDFile(t, svc, sb.ID, pid)
			overrideBrowserIdentity(t, tc.state)
			oldKill := killBrowserProcess
			t.Cleanup(func() { killBrowserProcess = oldKill })
			killBrowserProcess = func(int) error { t.Fatal("saving settings must never kill the browser"); return nil }
			view, err := svc.UpdateSettings(sb.ID, SettingsPatch{Timezone: stringPtr("America/New_York")}, nil)
			if err != nil || view.LocaleApplication != tc.want || view.Timezone != "America/New_York" {
				t.Fatalf("saved=%s application=%s err=%v", view.Timezone, view.LocaleApplication, err)
			}
			if browserPID(svc.Paths.BrowserDir(sb.ID)) != pid {
				t.Fatal("saving settings must not replace or remove the original browser PID")
			}
		})
	}
}

func TestSandboxLocaleSSHNoticeFollowsLogin(t *testing.T) {
	sb := NewSandbox("welcome")
	profile := sshWelcomeProfile(sb.ID)
	setup := renderSSHServerSetupScriptForTest(sb, 2222, true, false)
	if strings.Count(setup, profile) != 1 || strings.Contains(setup, "%!") {
		t.Fatal("managed terminal profile was not installed correctly")
	}
	for _, need := range []string{
		"SSH_CONNECTION", "LEE_LOCAL_TERMINAL", "[ -t 1 ]", "LEE_SSH_WELCOME", ". /etc/profile.d/00-lee-sandbox-locale.sh",
		"*i*)", ". /etc/profile.d/lee-sandbox-prompt",
	} {
		if !strings.Contains(profile, need) {
			t.Fatalf("terminal profile missing %q", need)
		}
	}
	for _, forbidden := range []string{sb.ID, "printf", "echo ", "Isolated environment", "隔離環境", "id -un"} {
		if strings.Contains(profile, forbidden) {
			t.Fatal("login still emits an extra notice or sandbox ID")
		}
	}
	for _, need := range []string{"PrintMotd no", "PrintLastLog no", "UsePAM yes", "容器中 · welcome", "\\033[1;33m"} {
		if !strings.Contains(setup, need) {
			t.Fatalf("quiet interactive login missing %q", need)
		}
	}
}
