package sbx

import "testing"

func TestRC7LocaleNormalizeAndLanguageList(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		wantFull string
		wantLang string
		wantList string
		wantOK   bool
	}{
		{name: "c", input: "C", wantFull: "C.UTF-8", wantLang: "C", wantList: "C", wantOK: true},
		{name: "c utf8 lower", input: "c.utf8", wantFull: "C.UTF-8", wantLang: "C", wantList: "C", wantOK: true},
		{name: "c utf8 canonical", input: "C.UTF-8", wantFull: "C.UTF-8", wantLang: "C", wantList: "C", wantOK: true},
		{name: "en us utf8", input: "en_US.utf8", wantFull: "en_US.UTF-8", wantLang: "en", wantList: "en_US:en", wantOK: true},
		{name: "zh cn utf8", input: "zh_CN.utf8", wantFull: "zh_CN.UTF-8", wantLang: "zh", wantList: "zh_CN:zh", wantOK: true},
		{name: "zh cn without charset", input: "zh_CN", wantFull: "zh_CN.UTF-8", wantLang: "zh", wantList: "zh_CN:zh", wantOK: true},
		{name: "short language", input: "zh", wantFull: "zh.UTF-8", wantLang: "zh", wantList: "zh", wantOK: true},
		{name: "language tag", input: "EN-us", wantFull: "en_US.UTF-8", wantLang: "en", wantList: "en_US:en", wantOK: true},
		{name: "locale modifier", input: "sr_RS.UTF-8@latin", wantFull: "sr_RS.UTF-8@latin", wantLang: "sr", wantList: "sr_RS:sr", wantOK: true},
		{name: "unsafe modifier", input: "en_US.UTF-8@a\nTZ=x", wantOK: false},
		{name: "unsupported encoding", input: "en_US.latin1", wantOK: false},
		{name: "invalid language", input: "english", wantOK: false},
		{name: "invalid territory", input: "en_US1", wantOK: false},
		{name: "empty", input: "  ", wantOK: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := normalizeLocale(tc.input)
			if ok != tc.wantOK {
				t.Fatalf("normalizeLocale(%q) ok=%v, want %v", tc.input, ok, tc.wantOK)
			}
			if !ok {
				return
			}
			if got != tc.wantFull {
				t.Fatalf("normalizeLocale(%q)=%q, want %q", tc.input, got, tc.wantFull)
			}
			full, _, languageList, partsOK := localeParts(tc.input)
			if !partsOK {
				t.Fatalf("localeParts(%q) rejected normalized locale", tc.input)
			}
			if full != tc.wantFull || languageList != tc.wantList {
				t.Fatalf("localeParts(%q)=(%q,%q), want full=%q list=%q",
					tc.input, full, languageList, tc.wantFull, tc.wantList)
			}
			if short := localeLanguageShort(tc.input); short != tc.wantLang {
				t.Fatalf("localeLanguageShort(%q)=%q, want %q", tc.input, short, tc.wantLang)
			}
		})
	}
}

func TestRC7LocaleSettingsValidationUsesSameParts(t *testing.T) {
	sb := NewSandbox("valid")
	patch := SettingsPatch{
		Locale:   stringPtr("zh_CN.utf8"),
		Timezone: stringPtr("China Standard Time"),
	}
	if _, err := applySettingsPatch(sb, patch); err != nil {
		t.Fatalf("applySettingsPatch: %v", err)
	}
	if sb.Locale != "zh_CN.UTF-8" {
		t.Fatalf("locale not normalized: %q", sb.Locale)
	}
	if sb.Timezone != "Asia/Shanghai" {
		t.Fatalf("timezone not mapped: %q", sb.Timezone)
	}

	for _, bad := range []string{"english", "en--US", "Asia/Not_A_Zone"} {
		if _, err := applySettingsPatch(NewSandbox("bad"), SettingsPatch{Locale: stringPtr(bad)}); err == nil {
			t.Fatalf("invalid locale %q was accepted", bad)
		}
	}
	if _, err := applySettingsPatch(NewSandbox("bad-tz"), SettingsPatch{Timezone: stringPtr("Not/AZone")}); err == nil {
		t.Fatal("invalid timezone was accepted")
	}
}

func stringPtr(s string) *string { return &s }
