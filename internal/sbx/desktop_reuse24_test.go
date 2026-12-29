package sbx

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/leevir7777/Lee-sandbox/internal/claudeinject"
)

// All process evidence and window operations are synthetic. This test reads
// a temporary managed profile and never looks up a real Desktop installation.
func TestDesktopReuse24SavedLanguage(t *testing.T) {
	for _, tc := range []struct {
		name, locale, content, wantError, wantLog string
		missing, noWindow, english                bool
	}{
		{name: "English flag but Chinese preference", locale: "en_US.UTF-8", content: `{"locale":"zh-Hans","other":"private-marker"}`, wantError: "界面语言与沙箱不同"},
		{name: "English workspace mismatch", locale: "en-US", content: `{"locale":"ja-JP"}`, english: true, wantError: "language differs"},
		{name: "English UI", locale: "en-US", content: `{"locale":"en-US"}`, wantLog: "已显示"},
		{name: "English regional catalog", locale: "en_GB.UTF-8", content: "\ufeff" + `{"locale":"en-US","other":9223372036854775807}`, wantLog: "已显示"},
		{name: "Chinese UI", locale: "zh_CN.UTF-8", content: `{"locale":"zh-Hans"}`, wantLog: "已显示"},
		{name: "Japanese UI", locale: "ja_JP.UTF-8", content: `{"locale":"ja-JP"}`, wantLog: "已显示"},
		{name: "legacy English missing key", locale: "en-US", content: `{"other":"private-marker"}`, wantLog: "语言未核实"},
		{name: "legacy English no config", locale: "en-US", missing: true, english: true, wantLog: "unverified"},
		{name: "malformed", locale: "en-US", content: `{"locale":"private-marker"`, wantError: "无法读取"},
		{name: "invalid preference", locale: "en-US", content: `{"locale":null}`, wantError: "无法读取"},
		{name: "window missing", locale: "en-US", content: `{"locale":"en-US"}`, noWindow: true, wantError: "未能显示原窗口"},
		{name: "window missing English", locale: "en-US", content: `{"locale":"en-US"}`, noWindow: true, english: true, wantError: "could not be restored"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newFeatureService(t)
			if tc.english {
				if err := s.Store.SetSetting(prefsKey, `{"language":"en-US"}`); err != nil {
					t.Fatal(err)
				}
			}
			sb := &Sandbox{ID: "synthetic", Locale: tc.locale, Timezone: "Etc/UTC"}
			profile := filepath.Join(claudeinject.DefaultManagedDir(s.Paths.BrowserDir(sb.ID)), "user-data")
			if err := os.MkdirAll(profile, 0700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(profile, "config.json")
			var before os.FileInfo
			if !tc.missing {
				if err := os.WriteFile(path, []byte(tc.content), 0600); err != nil {
					t.Fatal(err)
				}
				var err error
				before, err = os.Stat(path)
				if err != nil {
					t.Fatal(err)
				}
			}
			lang, _ := browserLanguage(sb.Locale)
			ev := desktopRouteEvidence{Running: true, MainPID: 37, MainStarted: 1234, Locale: lang, StartTimezone: sb.Timezone}
			if desktopLaunchCheck(ev, sb) != nil {
				t.Fatal("fixture must pass the original command-line check")
			}
			sess := &DesktopSession{SandboxID: sb.ID, PID: ev.MainPID, StartedMS: ev.MainStarted, State: DesktopStateRunning, done: make(chan struct{})}
			calls := 0
			restore := func(box *Sandbox, v desktopRouteEvidence) bool {
				if box != sb || v.MainPID != ev.MainPID || v.MainStarted != ev.MainStarted {
					t.Fatal("wrong window target")
				}
				calls++
				return !tc.noWindow
			}
			var logs []string
			wait, err := s.reuseSignedDesktop(sb, ev, sess, restore, func(line string) { logs = append(logs, line) })
			if tc.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantError) || strings.Contains(err.Error(), "private-marker") || wait != nil || len(logs) != 0 {
					t.Fatal("expected failure without a success event")
				}
				if (calls == 1) != tc.noWindow {
					t.Fatal("unexpected window operation")
				}
			} else if err != nil || wait == nil || calls != 1 || len(logs) != 1 || !strings.Contains(logs[0], tc.wantLog) || strings.Contains(logs[0], "private-marker") {
				t.Fatal("wrong restore outcome or missing legacy warning")
			}
			if sess.State != DesktopStateRunning || sess.PID != ev.MainPID {
				t.Fatal("running session was changed")
			}
			select {
			case <-sess.done:
				t.Fatal("running session stopped")
			default:
			}
			after, statErr := os.Stat(path)
			if tc.missing {
				if !os.IsNotExist(statErr) {
					t.Fatal("created a missing legacy file")
				}
			} else {
				data, e := os.ReadFile(path)
				if e != nil || statErr != nil || !os.SameFile(before, after) || !bytes.Equal(data, []byte(tc.content)) {
					t.Fatal("modified running profile")
				}
			}
		})
	}
}

func TestDesktopReuse24LegacyAndStaleWindow(t *testing.T) {
	s := &Service{Paths: Paths{Local: t.TempDir()}}
	sb := &Sandbox{ID: "legacy", Locale: "en-US", Timezone: "Etc/UTC"}
	ev := desktopRouteEvidence{Running: true, MainPID: 37, MainStarted: 1234, Locale: "en-US"}
	calls := 0
	restore := func(*Sandbox, desktopRouteEvidence) bool { calls++; return true }
	var line string
	wait, err := s.reuseSignedDesktop(sb, ev, nil, restore, func(v string) { line = v })
	if err != nil || wait == nil || wait() != nil || calls != 1 || !strings.Contains(line, "语言未核实") || !strings.Contains(line, "时区未记录") {
		t.Fatal("cross-process legacy notice")
	}
	if _, err := os.Stat(s.Paths.BrowserDir(sb.ID)); !os.IsNotExist(err) {
		t.Fatal("inspection created a profile")
	}
	for _, changed := range []string{"language", "timezone", "absent", "identity", "unavailable"} {
		w := ev
		var old *DesktopSession
		switch changed {
		case "language":
			w.Locale = "zh-CN"
		case "timezone":
			w.SettingsChanged = true
		case "absent":
			w.Running = false
		case "identity":
			old = &DesktopSession{PID: w.MainPID, StartedMS: w.MainStarted - 1, State: DesktopStateRunning, SandboxID: sb.ID}
		case "unavailable":
			w.Unavailable = true
		}
		if wait, err := s.reuseSignedDesktop(sb, w, old, restore, nil); err == nil || wait != nil || calls != 1 {
			t.Fatal("incorrect reuse", changed)
		}
	}
}
