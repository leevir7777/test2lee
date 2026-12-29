package sbx

import (
	"errors"
	"os"
	"strings"
	"testing"
)

func TestRC7GuestLocaleEnvironmentDefaultsAndIsolation(t *testing.T) {
	t.Setenv("LANG", "host-LANG")
	t.Setenv("LC_ALL", "host-LC_ALL")
	t.Setenv("TZ", "host-TZ")

	empty := NewSandbox("empty")
	empty.Locale = ""
	empty.Timezone = ""
	zh := NewSandbox("zh")
	zh.Locale = "zh_CN.utf8"
	zh.Timezone = "China Standard Time"
	en := NewSandbox("en")
	en.Locale = "en_US.UTF-8"
	en.Timezone = "America/Los_Angeles"

	want := map[string]map[string]string{
		"empty": {
			"LANG": "zh_CN.UTF-8", "LC_ALL": "zh_CN.UTF-8",
			"LANGUAGE": "zh_CN:zh", "TZ": "Asia/Shanghai",
		},
		"zh": {
			"LANG": "zh_CN.UTF-8", "LC_ALL": "zh_CN.UTF-8",
			"LANGUAGE": "zh_CN:zh", "TZ": "Asia/Shanghai",
		},
		"en": {
			"LANG": "en_US.UTF-8", "LC_ALL": "en_US.UTF-8",
			"LANGUAGE": "en_US:en", "TZ": "America/Los_Angeles",
		},
	}

	for name, sb := range map[string]*Sandbox{"empty": empty, "zh": zh, "en": en} {
		got := guestLocaleEnvironment(sb)
		for k, v := range want[name] {
			if got[k] != v {
				t.Fatalf("%s env %s=%q, want %q (all=%v)", name, k, got[k], v, got)
			}
		}
	}

	if os.Getenv("LANG") != "host-LANG" || os.Getenv("LC_ALL") != "host-LC_ALL" || os.Getenv("TZ") != "host-TZ" {
		t.Fatal("host process environment was mutated")
	}

	rt := &Runtime{
		rootExecFn: func(sb *Sandbox, script string) (string, error) {
			return script, nil
		},
		scriptFn: func(sb *Sandbox, script string) (string, error) {
			return script, nil
		},
		execFn: func(sb *Sandbox, args ...string) (string, error) {
			return strings.Join(args, "\x00"), nil
		},
	}

	rootOut, err := rt.RootExec(zh, "printf '%s\\n' \"$LANG\"")
	if err != nil {
		t.Fatal(err)
	}
	assertLocalePrefix(t, rootOut, want["zh"], "root")

	scriptOut, err := rt.Script(en, "printf '%s\\n' \"$TZ\"")
	if err != nil {
		t.Fatal(err)
	}
	assertLocalePrefix(t, scriptOut, want["en"], "script")

	execOut, err := rt.Exec(zh, "printf", "%s", "$LANG")
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{"env", "LANG=zh_CN.UTF-8", "LC_ALL=zh_CN.UTF-8", "LANGUAGE=zh_CN:zh", "TZ=Asia/Shanghai"} {
		if !strings.Contains(execOut, token) {
			t.Fatalf("Exec args %q missing %q", execOut, token)
		}
	}

	// RootExecContext has the same pure script wrapper available for the
	// cancellation-aware bash -s channel; r07_guest_exec.go must call it.
	ctxScript := wrapGuestLocaleScript(zh, "echo contextual")
	assertLocalePrefix(t, ctxScript, want["zh"], "context")
	if !strings.HasSuffix(strings.TrimSpace(ctxScript), "echo contextual") {
		t.Fatalf("original guest script was not preserved: %q", ctxScript)
	}

	// The cancellation-aware channel must use the same wrapper on its
	// `wsl ... bash -s` stdin path.
	source, err := os.ReadFile("r07_guest_exec.go")
	if err != nil {
		t.Fatalf("read r07_guest_exec.go: %v", err)
	}
	if !strings.Contains(string(source), `"bash", "-s"`) {
		t.Fatal("r07 guest exec no longer uses bash -s")
	}
	if !strings.Contains(string(source), "wrapGuestLocaleScript(sb, script)") {
		t.Fatal("r07 guest exec does not inject sandbox locale environment")
	}

	// A failing guest command must remain an error instead of being swallowed.
	wantErr := errors.New("localedef failed")
	failRT := &Runtime{rootExecFn: func(*Sandbox, string) (string, error) { return "", wantErr }}
	if _, err := failRT.RootExec(zh, "set -e; localedef"); !errors.Is(err, wantErr) {
		t.Fatalf("RootExec error=%v, want %v", err, wantErr)
	}
}

func assertLocalePrefix(t *testing.T, script string, env map[string]string, channel string) {
	t.Helper()
	for _, key := range []string{"LANG", "LC_ALL", "LANGUAGE", "TZ"} {
		wantLine := "export " + key + "=" + shQuote(env[key])
		if !strings.Contains(script, wantLine) {
			t.Fatalf("%s script missing %q:\n%s", channel, wantLine, script)
		}
	}
}

func TestRC7GuestLocaleScriptQuoteIsSafe(t *testing.T) {
	sb := NewSandbox("quote")
	sb.Locale = "zh_CN.UTF-8"
	sb.Timezone = "Asia/Shanghai"
	script := wrapGuestLocaleScript(sb, "echo ok")
	if strings.Contains(script, "LANG=zh_CN.UTF-8") && !strings.Contains(script, "LANG='zh_CN.UTF-8'") {
		t.Fatalf("locale assignment is not shell-quoted: %s", script)
	}
	if !strings.Contains(script, "export TZ='Asia/Shanghai'") {
		t.Fatalf("timezone assignment is not shell-quoted: %s", script)
	}
}

func TestRC7ApplyLocaleTimezoneScriptIsFailClosed(t *testing.T) {
	script := applyLocaleTimezoneScript("zh_CN.UTF-8", "zh_CN", "Asia/Shanghai")
	for _, want := range []string{
		"set -euo pipefail",
		"/etc/locale.gen",
		"touch /etc/locale.gen",
		"locale-gen",
		"localedef -i 'zh_CN' -f UTF-8 'zh_CN.UTF-8'",
		"locale -a",
		"LC_ALL='zh_CN.UTF-8' locale charmap",
		"/usr/share/zoneinfo/Asia/Shanghai",
		"ln -sfn '/usr/share/zoneinfo/Asia/Shanghai' /etc/localtime",
		"export TZ='Asia/Shanghai'",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("apply script missing %q:\n%s", want, script)
		}
	}
	for _, line := range strings.Split(script, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.Contains(trimmed, "localedef") && strings.Contains(trimmed, "|| true") {
			t.Fatalf("localedef failure is swallowed on line %q:\n%s", trimmed, script)
		}
		if strings.Contains(trimmed, "locale-gen") && strings.Contains(trimmed, "|| true") {
			t.Fatalf("locale-gen failure is swallowed on line %q:\n%s", trimmed, script)
		}
	}
}

func TestRC7ApplyLocaleTimezonePropagatesGuestFailure(t *testing.T) {
	rt := &Runtime{rootExecFn: func(sb *Sandbox, script string) (string, error) {
		if !strings.Contains(script, "localedef") {
			t.Errorf("apply script did not contain localedef")
		}
		return "localedef: cannot create locale", errors.New("exit status 1")
	}}
	sb := NewSandbox("fail")
	sb.Locale = "zh_CN.UTF-8"
	sb.Timezone = "Asia/Shanghai"
	if err := rt.ApplyLocaleTimezone(sb); err == nil {
		t.Fatal("expected localedef failure to be returned")
	}
}

func TestRC7LiveLocaleApplyReturnsError(t *testing.T) {
	rt := &Runtime{rootExecFn: func(*Sandbox, string) (string, error) {
		return "", errors.New("locale validation failed")
	}}
	s := &Service{runtime: rt}
	sb := NewSandbox("live")
	sb.Status = StatusRunning
	sb.Locale = "zh_CN.UTF-8"
	sb.Timezone = "Asia/Shanghai"
	if err := s.applySandboxLocaleLive(sb, func(string) {}); err == nil {
		t.Fatal("live locale apply error was swallowed")
	}
}
