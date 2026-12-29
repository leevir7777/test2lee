package sbx

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRC7WindowsTimezoneMapping(t *testing.T) {
	tests := []struct {
		in   string
		want string
		ok   bool
	}{
		{"China Standard Time", "Asia/Shanghai", true},
		{"china standard time", "Asia/Shanghai", true},
		{"UTC", "UTC", true},
		{"Eastern Standard Time", "America/New_York", true},
		{"Pacific Standard Time", "America/Los_Angeles", true},
		{"Central Standard Time", "America/Chicago", true},
		{"Mountain Standard Time", "America/Denver", true},
		{"Tokyo Standard Time", "Asia/Tokyo", true},
		{"Seoul Standard Time", "Asia/Seoul", true},
		{"Singapore Standard Time", "Asia/Singapore", true},
		{"India Standard Time", "Asia/Kolkata", true},
		{"GMT Standard Time", "Europe/London", true},
		{"Central European Standard Time", "Europe/Berlin", true},
		{"Romance Standard Time", "Europe/Paris", true},
		{"Russia Standard Time", "Europe/Moscow", true},
		{"AUS Eastern Standard Time", "Australia/Sydney", true},
		{"Australia Central Standard Time", "Australia/Adelaide", true},
		{"Australia Western Standard Time", "Australia/Perth", true},
		{"New Zealand Standard Time", "Pacific/Auckland", true},
		{"Asia/Shanghai", "Asia/Shanghai", true},
		{"Not A Timezone", "", false},
		{"", "", false},
	}
	for _, tc := range tests {
		got, ok := WindowsTimezoneToIANA(tc.in)
		if ok != tc.ok {
			t.Fatalf("WindowsTimezoneToIANA(%q) ok=%v, want %v (got %q)", tc.in, ok, tc.want, got)
		}
		if ok && got != tc.want {
			t.Fatalf("WindowsTimezoneToIANA(%q)=%q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestRC7CanonicalDefaultsMatchFrontendFallback(t *testing.T) {
	if ProductDefaultLocale != "zh_CN.UTF-8" {
		t.Fatalf("ProductDefaultLocale=%q", ProductDefaultLocale)
	}
	if ProductDefaultTimezone != "Asia/Shanghai" {
		t.Fatalf("ProductDefaultTimezone=%q", ProductDefaultTimezone)
	}
	if got := EffectiveDefaultLocale(); got != ProductDefaultLocale {
		t.Fatalf("EffectiveDefaultLocale=%q", got)
	}
	if got := EffectiveDefaultTimezone(); got != ProductDefaultTimezone {
		t.Fatalf("EffectiveDefaultTimezone=%q", got)
	}

	prefs := DefaultPrefs()
	if prefs.DefaultLocale != ProductDefaultLocale || prefs.DefaultTimezone != ProductDefaultTimezone {
		t.Fatalf("DefaultPrefs locale/timezone=%q/%q", prefs.DefaultLocale, prefs.DefaultTimezone)
	}

	appJS, err := os.ReadFile(filepath.Join("web", "app.js"))
	if err != nil {
		t.Fatalf("read web/app.js: %v", err)
	}
	for _, want := range []string{ProductDefaultTimezone, ProductDefaultLocale} {
		if !strings.Contains(string(appJS), want) {
			t.Fatalf("frontend fallback does not contain %q", want)
		}
	}
}

func TestRC7EmptySandboxUsesCanonicalDefaults(t *testing.T) {
	sb := NewSandbox("empty")
	sb.Locale = ""
	sb.Timezone = ""
	env := guestLocaleEnvironment(sb)
	if env["LANG"] != ProductDefaultLocale || env["TZ"] != ProductDefaultTimezone {
		t.Fatalf("effective env=%v", env)
	}
}
