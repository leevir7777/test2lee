package sbx

import (
	"strings"
	"testing"
)

// R7-P1-11: the guest unit must not unconditionally flush nftables/DNS on
// every stop. Only an explicit destroy/remove writes the one-shot clear
// marker; restart, crash and bad-config exits keep the rules and local DNS.
func TestRC7GuestFirewallClearGatedByExplicitStopMarker(t *testing.T) {
	if GuestClearMarkerPath != "/run/lee-sandbox/allow-clear" {
		t.Fatalf("marker path = %q", GuestClearMarkerPath)
	}

	var stopPost string
	for _, line := range strings.Split(GuestAgentUnit, "\n") {
		if strings.HasPrefix(line, "ExecStopPost=") {
			stopPost = strings.TrimSpace(line)
		}
	}
	if stopPost == "" {
		t.Fatal("ExecStopPost missing from guest unit")
	}
	if !strings.Contains(stopPost, "firewall-clear --if-stopped") {
		t.Fatalf("ExecStopPost must use --if-stopped, got %q", stopPost)
	}
	// The old unconditional invocation must be gone.
	if stopPost == "ExecStopPost="+GuestAgentInstallPath+" firewall-clear" {
		t.Fatalf("unconditional firewall-clear still present: %q", stopPost)
	}

	remove := renderGuestAgentRemove()
	touch := strings.Index(remove, "touch "+GuestClearMarkerPath)
	disable := strings.Index(remove, "systemctl disable --now")
	if touch < 0 {
		t.Fatal("explicit remove must touch the clear marker")
	}
	if disable < 0 {
		t.Fatal("explicit remove must disable the unit")
	}
	if touch > disable {
		t.Fatal("marker must be written before systemctl stop/disable so ExecStopPost sees it")
	}
	if !strings.Contains(remove, "firewall-clear --if-stopped") {
		t.Fatal("remove script should also clear directly when the stop hook did not run")
	}
	if !strings.Contains(remove, "rm -f "+GuestClearMarkerPath) {
		t.Fatal("remove script must clean up the marker")
	}

	// A restart must not carry a stale marker into the stop-post hook.
	if !strings.Contains(guestClearMarkerRemoveCmd, GuestClearMarkerPath) {
		t.Fatal("start path must remove a stale clear marker before restart")
	}
}
