package sbx

import (
	"testing"
)

func TestDesktopRegistryReserveDuplicateAndTerminalStop(t *testing.T) {
	s := &Service{}

	first := s.reserveDesktop("sandbox-1", "/managed")
	if first == nil {
		t.Fatal("first reservation failed")
	}
	if got := s.activeDesktop("sandbox-1"); got != first {
		t.Fatal("active desktop should be returned for duplicate launch")
	}
	if second := s.reserveDesktop("sandbox-1", "/managed"); second != nil {
		t.Fatal("second reservation should not overwrite an active session")
	}

	status, ok := s.DesktopInstanceStatusFor("sandbox-1")
	if !ok || status.SandboxID != "sandbox-1" || status.State != DesktopStateStarting {
		t.Fatalf("unexpected registered status: %+v ok=%v", status, ok)
	}

	// A terminal/exited session is idempotently stopped and can be replaced.
	s.desktopMu.Lock()
	first.State = DesktopStateExited
	close(first.done)
	s.desktopMu.Unlock()
	if err := s.StopClaudeDesktop("sandbox-1"); err != nil {
		t.Fatalf("stop terminal session: %v", err)
	}
	if s.activeDesktop("sandbox-1") != nil {
		t.Fatal("exited session should not be active")
	}
	if next := s.reserveDesktop("sandbox-1", "/managed"); next == nil || next == first {
		t.Fatal("a new launch after exit should register a fresh session")
	}

	all := s.DesktopInstanceStatuses()
	if len(all) != 1 {
		t.Fatalf("expected one retained registry record, got %d", len(all))
	}
}

func TestStopMissingDesktopIsIdempotent(t *testing.T) {
	s := &Service{}
	if err := s.StopClaudeDesktop("missing"); err != nil {
		t.Fatalf("stop missing session should be nil: %v", err)
	}
}

func TestDesktopReuseTracksSandboxSettings(t *testing.T) {
	s := &Service{}
	box := Sandbox{ID: "box", Locale: "zh_CN.UTF-8", Timezone: "Asia/Shanghai"}
	p := Ports{BrowserSocks: 18100}
	session := s.reserveDesktopSettings(box.ID, settingsForDesktop(&box, p))
	if session == nil || session.launchSettings == nil || s.checkDesktopSettings(session, &box, p) != nil {
		t.Fatal("valid reuse")
	}
	if s.reserveDesktopSettings(box.ID, settingsForDesktop(&box, p)) != nil {
		t.Fatal("duplicate launch")
	}
	for _, change := range []string{"locale", "timezone", "port"} {
		copyBox, copyPorts := box, p
		switch change {
		case "locale":
			copyBox.Locale = "ja_JP.UTF-8"
		case "timezone":
			copyBox.Timezone = "Asia/Tokyo"
		case "port":
			copyPorts.BrowserSocks++
		}
		if s.checkDesktopSettings(session, &copyBox, copyPorts) == nil {
			t.Errorf("%s mismatch not detected", change)
		}
	}
}
