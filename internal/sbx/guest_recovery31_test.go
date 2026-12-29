package sbx

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/sbxguest"
)

func TestGuestRecovery31CurrentHeartbeat(t *testing.T) {
	sb := &Sandbox{ID: "sbx_current0031", GuestProxyPassword: "private-placeholder"}
	r := &Runtime{Paths: Paths{Local: t.TempDir(), Roaming: t.TempDir()}}
	p, err := r.Paths.EnsurePorts(sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	cfg := NewGuestConfig(sb, p, "192.0.2.1")
	cfg.HeartbeatMS = 1000
	cfg.SourceID = "128:93"
	data, err := cfg.JSON()
	if err != nil || strings.Contains(string(data), "128:93") {
		t.Fatal("runtime-only identity changed the wire format")
	}
	initial := sbxguest.NewState(cfg, "boot", 91)
	state := initial
	source := cfg.SourceID
	configErr := false
	calls := 0
	r.guestContextFn = func(ctx context.Context, _ *Sandbox, user, script string) (string, error) {
		calls++
		if _, ok := ctx.Deadline(); !ok || user != "root" {
			t.Fatal("unbounded guest check")
		}
		if strings.Contains(script, "cat "+GuestRuntimeConfigPath) {
			if strings.Count(script, "stat -Lc '%d:%i'") != 2 {
				t.Fatal("configuration not checked before and after read")
			}
			if configErr {
				return "private-placeholder", errors.New("private-placeholder")
			}
			return "source=" + source + "\r\n" + string(data), nil
		}
		if !strings.Contains(script, "test \"$(stat -Lc '%d:%i' "+GuestRuntimeConfigPath+")\" = "+shQuote(source)) {
			t.Fatal("missing final config recheck")
		}
		return "boot\r\n91\r\n" + string(sbxguest.RenderState(state)), nil
	}
	verify := func() error { return r.verifyGuestRecovery(t.Context(), sb) }
	if err := verify(); err != nil {
		t.Fatal(err)
	}
	source = "128:94"
	if err := verify(); !errors.Is(err, errGuestConfigReplaced) {
		t.Fatal("old heartbeat accepted after same-port config rewrite", err)
	}
	state.ConfigSourceID = source
	if err := verify(); err != nil {
		t.Fatal(err)
	}
	state.ConfigSourceID = "" // Older guests omit the optional state extension.
	if err := verify(); err != nil {
		t.Fatal("legacy guest rejected", err)
	}
	state.Firewall = sbxguest.FirewallUnsynced
	if err := verify(); err == nil {
		t.Fatal("firewall failure recovered as running")
	}
	state = initial
	source = cfg.SourceID
	for _, offset := range []time.Duration{-10 * time.Second, 3 * time.Minute} {
		state.UpdatedAt = time.Now().Add(offset).Format(time.RFC3339)
		if _, err := r.GuestAgentState(sb); !errors.Is(err, errGuestHeartbeatStale) {
			t.Fatal("bad heartbeat accepted", err)
		}
	}
	state = initial
	configErr = true
	if err := verify(); err == nil || strings.Contains(err.Error(), "private-placeholder") {
		t.Fatal("configuration read error reused prior success or leaked secrets")
	}
	configErr = false
	source = "private-placeholder"
	if err := verify(); err == nil || strings.Contains(err.Error(), "private-placeholder") {
		t.Fatal("invalid source accepted or echoed")
	}
	source = cfg.SourceID
	if err := verify(); err != nil {
		t.Fatal(err)
	}
	prev := calls
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := r.verifyGuestRecovery(ctx, sb); !errors.Is(err, context.Canceled) || calls != prev {
		t.Fatal("cancelled recovery reached guest")
	}
}

func TestGuestRecovery31AtomicConfiguration(t *testing.T) {
	sb := &Sandbox{ID: "sbx_current0031", GuestProxyPassword: "private-placeholder"}
	cfg := NewGuestConfig(sb, Ports{VMSocks: 31601}, "192.0.2.1")
	r := &Runtime{}
	r.guestContextFn = func(ctx context.Context, _ *Sandbox, user, script string) (string, error) {
		if _, ok := ctx.Deadline(); !ok || user != "root" {
			t.Fatal("unexpected write context")
		}
		for _, part := range []string{"umask 077", "mktemp " + GuestRuntimeDir + "/.config.", "trap 'rm -f -- \"$tmp\"' EXIT", "cat >\"$tmp\"", "chmod 0600 \"$tmp\"", "mv -fT -- \"$tmp\" " + GuestRuntimeConfigPath, "trap - EXIT"} {
			if !strings.Contains(script, part) {
				t.Fatalf("missing publication step %s", part)
			}
		}
		if strings.Contains(script, "cat >"+GuestRuntimeConfigPath) {
			t.Fatal("live config truncated in place")
		}
		return "private-placeholder", errors.New("private-placeholder")
	}
	if err := r.WriteGuestRuntimeConfig(sb, cfg); err == nil || strings.Contains(err.Error(), "private-placeholder") {
		t.Fatal("write failure hidden or unredacted")
	}
}

func TestGuestRecovery31AgeBoundaries(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	for _, pair := range []struct {
		interval, seconds int
		want              bool
	}{
		{0, 119, true}, {0, 121, false}, {1000, 8, true}, {1000, 9, false}, {10000, 40, true}, {10000, 41, false}, {30000, 120, true}, {30000, -121, false},
	} {
		stamp := now.Add(-time.Duration(pair.seconds) * time.Second).Format(time.RFC3339)
		if guestHeartbeatFresh(stamp, pair.interval, now) != pair.want {
			t.Fatalf("bad age policy %+v", pair)
		}
	}
}
