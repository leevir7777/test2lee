//go:build windows

package sbx

import (
	"errors"
	"testing"
)

func TestApplyWindowsAutostartLocalizedDeleteAbsent(t *testing.T) {
	s := newFeatureService(t)
	var writes int
	fakeStartup(t, startupAccess{
		read:  func() (string, error) { return "", nil },
		write: func(string) error { writes++; return errors.New("unexpected startup write") },
	})
	// Missing values are determined by the native result, independent of
	// command output, code page and language. Reapplying off is a no-op.
	if _, err := s.UpdatePrefs(Prefs{syncLaunchAtLogin: true}); err != nil || writes != 0 {
		t.Fatalf("already absent: %v writes=%d", err, writes)
	}
}

func TestStartup40UnrelatedSettingsAndReadFailure(t *testing.T) {
	s := newFeatureService(t)
	var writes int
	var readErr error
	fakeStartup(t, startupAccess{
		read:  func() (string, error) { return "stale entry", readErr },
		write: func(string) error { writes++; return errors.New("写入失败") },
	})
	p := s.Prefs()
	p.Theme = "dark"
	if _, err := s.UpdatePrefs(p); err != nil || writes != 0 {
		t.Fatal("unrelated save touched startup")
	}
	p.syncLaunchAtLogin = true
	if _, err := s.UpdatePrefs(p); err == nil || writes != 1 {
		t.Fatal("write error ignored")
	}
	readErr = errors.New("拒绝访问")
	if _, err := s.UpdatePrefs(p); !errors.Is(err, readErr) || writes != 1 {
		t.Fatal("unreadable incorrectly treated as absent")
	}
}
