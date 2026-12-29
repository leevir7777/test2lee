package sbx

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

func TestCLIInspectorOffer68(t *testing.T) {
	g := fixtureGrant67()
	for _, code := range []string{"denied", "inventory:ActiveStore:denied", "inventory:PersistentStore:denied", "inventory:blocks:denied", "inventory:ProtocolPort:denied", "inventory:Application:denied", "inventory:Address:denied"} {
		offer, msg := cliRepairOffer(g, code, false)
		if offer == nil || !offer.inspect || !strings.Contains(msg, "未添加") || !strings.Contains(offer.scope(), "再次征求同意") {
			t.Fatal(code)
		}
		if elevated, _ := cliRepairOffer(g, code, true); elevated != nil {
			t.Fatal("denied again", code)
		}
		if err := runCLIWallTransaction(t.Context(), *offer, cliWallOps{}); err == nil {
			t.Fatal("read offer used to write")
		}
		if err := runCLIWallTool(*offer, false); err == nil {
			t.Fatal("invalid tool authorization")
		}
	}
	for _, code := range []string{"inventory:blocks:read", "provider", "exists", "policy", "off", "block", "", "inventory:bad:denied"} {
		if offer, _ := cliRepairOffer(g, code, false); offer != nil {
			t.Fatal(code)
		}
	}
}

func TestCLIInspectorProtocol68(t *testing.T) {
	// All writes are simulated. Both protocol endpoints and transaction
	// code are the same functions used by the Windows application.
	const id = "{58232811-6c44-42ee-a66b-1056b63acf25}"
	for _, tc := range []struct {
		name, decision, want string
		ok                   bool
	}{
		{"public", "block", "consent check add narrow probe ", true},
		{"generic", "eligible:private", "consent check add probe ", true},
		{"decline", "block", "consent ", false},
		{"protected", "block", "", false},
		{"denied", "inventory:ActiveStore:denied", "", false},
		{"stale", "block", "consent check ", false},
		{"wrong-install", "block", "", false},
		{"blocked-after", "block", "consent check add narrow probe restore remove ", false},
		{"local-change", "block", "consent check ", false},
		{"rule-failure", "block", "consent check add narrow restore remove ", false},
		{"target-failure", "block", "consent check add narrow remove ", false},
		{"unknown-owner", "block", "consent check add ", false},
		{"unmerged", "block", "consent check add remove ", false},
		{"already-exists", "exists", "", false},
		{"failed-restore", "block", "consent check add narrow probe restore remove ", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			client, server := net.Pipe()
			defer client.Close()
			g := fixtureGrant67()
			g.name = "LeeSandbox-WSL-0123456789abcdef"
			g.profiles = "domain,private,public"
			g.process = trafficInstance{PID: 4256, StartedMS: 20261228}
			target := g
			target.inspect = true
			var events strings.Builder
			var grant cliGrant
			var view = cliWallView{known: true}
			idReads := 0
			valid := true
			record := func(item string) { events.WriteString(item + " ") }
			ops := cliInspectorOps{
				guard:  func(v cliGrant) bool { return v == g && tc.name != "wrong-install" },
				policy: func(context.Context, cliGrant) string { return tc.decision },
				publicID: func(ctx context.Context, v cliGrant) string {
					idReads++
					if tc.name == "protected" || tc.name == "local-change" && idReads > 1 {
						return ""
					}
					return id
				},
				confirm: func(a, b cliGrant) bool {
					valid = valid && a.profiles == "private" && !b.inspect
					grant = b
					record("consent")
					return true
				},
				confirmPort: func(a, b cliGrant, s string) bool {
					valid = valid && s == id && a.profiles == "public" && b.profiles == "public" && !b.inspect && a.name == g.name &&
						strings.HasPrefix(b.name, g.name+"-pub-"+cliPublicKey(id)+"-") && len(b.name) == len(g.name)+70
					grant = b
					record("consent")
					return tc.name != "decline"
				},
				read: func(_ context.Context, r cliGrant) cliWallView { valid = valid && r == grant; return view },
				apply: func(r cliGrant, remove bool) error {
					valid = valid && r == grant
					if remove {
						record("remove")
						view = cliWallView{known: true}
					} else {
						record("add")
						view = cliWallView{known: tc.name != "unknown-owner", id: "new", enforced: tc.name != "unmerged"}
					}
					return nil
				},
				update: func(_ context.Context, r cliGrant, s string, exclude bool) error {
					valid = valid && r.name == g.name && s == id && r.profiles == "public" && r.port == g.port && view.enforced
					if exclude {
						record("narrow")
					} else {
						record("restore")
					}
					if tc.name == "target-failure" && exclude {
						return errCLIPublicTarget
					}
					if tc.name == "rule-failure" && exclude || tc.name == "failed-restore" && !exclude {
						return errCLIPublicWrite
					}
					return nil
				},
			}
			done := make(chan error, 1)
			go func() { defer server.Close(); done <- cliServeInspection(ctx, server, ops) }()
			err := cliInspectClient(ctx, client, target, func(after bool) bool {
				if after {
					record("probe")
					return tc.name != "blocked-after" && tc.name != "failed-restore"
				}
				record("check")
				return tc.name != "stale"
			})
			e := <-done
			if (err == nil) != tc.ok || (e == nil) != tc.ok || !valid || events.String() != tc.want {
				t.Fatalf("client=%v server=%v valid=%t events=%q", err, e, valid, events.String())
			}
			if tc.name == "failed-restore" && !strings.Contains(err.Error(), id) {
				t.Fatal("no manual recovery information")
			}
			switch tc.name {
			case "target-failure", "rule-failure":
				want := errCLIPublicTarget
				if tc.name == "rule-failure" {
					want = errCLIPublicWrite
				}
				if !strings.Contains(err.Error(), want.Error()) || strings.Contains(err.Error(), "407") || !strings.Contains(err.Error(), "已撤销") {
					t.Fatal("reported a guest probe that never happened", err)
				}
			case "blocked-after":
				if !strings.Contains(err.Error(), "407") || !strings.Contains(err.Error(), "已恢复原公用网络阻止范围") {
					t.Fatal("missing verification or rollback", err)
				}
			}
		})
	}
}

func TestCLIInspectorBadFrames68(t *testing.T) {
	for _, raw := range []string{"", "\x00\x00", "\x80\x01", "\x00\x08{", "\x00\x02!!"} {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		a, b := net.Pipe()
		go func() { defer a.Close(); a.Write([]byte(raw)) }()
		if cliServeInspection(ctx, b, cliInspectorOps{}) == nil {
			t.Fatal("invalid frame")
		}
		b.Close()
		cancel()
	}
}
