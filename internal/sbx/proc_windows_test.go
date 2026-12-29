//go:build windows

package sbx

import "testing"

func TestCommandLineMatchesProfile(t *testing.T) {
	profile := `C:\Users\Lee\Lee Sandbox\profiles\sbx_1\fingerprint-profile`
	simple := `C:\Profiles\sbx1\fingerprint-profile`
	other := `C:\Users\Lee\Lee Sandbox\profiles\sbx_10\fingerprint-profile`
	cases := []struct {
		name string
		line string
		want bool
	}{
		{"quoted value with spaces", `chrome.exe --user-data-dir="` + profile + `" --remote-debugging-port=9222`, true},
		{"whole arg quoted", `chrome.exe "--user-data-dir=` + profile + `" --remote-debugging-port=9222`, true},
		{"separate value", `chrome.exe --user-data-dir "` + profile + `" --remote-debugging-port=9222`, true},
		{"similar prefix is foreign", `chrome.exe --user-data-dir="` + other + `"`, false},
		{"embedded in other arg is foreign", `chrome.exe --foo=--user-data-dir=` + profile, false},
		{"profile only in another parameter", `chrome.exe --remote-debugging-port=9222`, false},
		{"missing value", `chrome.exe --user-data-dir=`, false},
	}
	for _, tc := range cases {
		if got := commandLineMatchesProfile(tc.line, profile); got != tc.want {
			t.Errorf("%s: got %v want %v (%s)", tc.name, got, tc.want, tc.line)
		}
	}
	if !commandLineMatchesProfile(`chrome.exe --user-data-dir=`+simple+` --remote-debugging-port=9222`, simple) {
		t.Error("unquoted simple profile path should match")
	}
	if !commandLineMatchesProfile(`msedge.exe --user-data-dir=`+simple, simple) {
		t.Error("msedge with simple unquoted profile should match")
	}
	if isBrowserExecutable(`C:\Windows\System32\cmd.exe`) {
		t.Error("cmd.exe must not be treated as a browser")
	}
	if !isBrowserExecutable(`C:\Program Files\Google\Chrome\Application\chrome.exe`) {
		t.Error("chrome.exe should be a browser")
	}
}
