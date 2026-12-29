package sbx

import (
	"os"
	"strings"
	"testing"
)

func TestRestoreDesktopWindowRejectsUnknown(t *testing.T) {
	s := newV030Service(t)
	sb := NewSandbox("restore")
	for _, ev := range []desktopRouteEvidence{{}, {Running: true}, {Running: true, Conflict: true}, {Running: true, MainPID: os.Getpid(), MainStarted: processCreationMS(os.Getpid())}} {
		if s.restoreDesktopWindow(sb, ev) {
			t.Fatal("unverified window accepted")
		}
	}
}
func TestRestoreDesktopWindowScoped(t *testing.T) {
	ids := strings.Fields(os.Getenv("LEE_QA_DESKTOP_IDS"))
	if len(ids) != 2 || os.Getenv("LEE_QA_WINDOW_REUSE") != "1" {
		t.Skip("two opt-in managed clients")
	}
	s, e := OpenWorker()
	if e != nil {
		t.Fatal("no worker")
	}
	defer s.Close()
	for i, id := range ids {
		sb, e := s.get(id)
		if e != nil {
			t.Fatal("missing sandbox")
		}
		peer, e := s.get(ids[1-i])
		if e != nil {
			t.Fatal("peer lookup")
		}
		ev := s.observeDesktopRoute(sb)
		if !ev.Running || ev.Conflict || ev.MainStarted <= 0 || ev.MainPID <= 0 {
			t.Fatal("session identity")
		}
		if s.restoreDesktopWindow(peer, ev) {
			t.Fatal("restored other user profile")
		}
		stale := ev
		stale.MainStarted--
		if s.restoreDesktopWindow(sb, stale) {
			t.Fatal("stale PID accepted")
		}
		if !s.restoreDesktopWindow(sb, ev) {
			t.Fatal("confirmed desktop not found")
		}
		t.Logf("index=%d matching profile restored; wrong profile and stale creation time rejected", i)
	}
}
