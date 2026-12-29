package sbx

import (
	"context"
	"os"
	"testing"
)

func TestCLIPolicyDefaults(t *testing.T) {
	ready := cliProfile{1, 4, 1, 1}
	profiles := map[string]cliProfile{"Domain": ready, "Public": ready}
	if profileDecision(profiles) != "" {
		t.Fatal("incomplete policy")
	}
	for _, p := range []cliProfile{{0, 4, 1, 1}, {1, 0, 1, 1}, {1, 4, 0, 1}, {1, 4, 1, 0}, {1, 4, 2, 2}} {
		profiles["Private"] = p
		if profileDecision(profiles) != "policy" {
			t.Fatal("ambiguous policy", p)
		}
	}
	profiles["Private"] = ready
	if profileDecision(profiles) != "eligible" {
		t.Fatal("active policy")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if nativeCLIPolicy(ctx, cliGrant{}) != "" {
		t.Fatal("accepted cancelled inspection")
	}
}
func TestLiveCLIActiveStore66(t *testing.T) {
	if os.Getenv("LEE_QA_ACTIVE66") != "readonly" {
		t.Skip("explicit local read-only WMI inspection")
	}
	g := cliGrant{port: 54321, name: "Lee-Policy-Read-Only-Fixture", program: "C:\\LeeFixture\\mihomo.exe"}
	s := nativeCLIPolicy(t.Context(), g)
	t.Log("profile result", s)
	if s == "" {
		t.Error("unverified profile")
	}
	s = withActiveStore(t.Context(), func(store activeStore) string { return store.inboundPolicy(g) })
	t.Log("inbound result", s)
	if s == "" {
		t.Error("unverified inbound rules")
	}
}
