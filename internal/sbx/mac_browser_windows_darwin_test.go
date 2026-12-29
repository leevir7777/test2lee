package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

// Called after the packaged Chromium has loaded the local SOCKS fixture and
// created a second window. Uses the real private pipe, with no public port.
func checkMacBrowserWindows(t *testing.T, p Paths, sb *Sandbox, ports Ports, c *browserControl) {
	t.Helper()
	s := &Service{Paths: p}
	ports.SSH = 2222
	r34must(t, p.savePorts(sb.ID, ports))
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	rows := s.macBrowserWindows(ctx, sb)
	if len(rows) != 2 || rows[0].id == rows[1].id {
		t.Fatalf("expected two distinct browser windows, got %d", len(rows))
	}
	if n := len(s.macBrowserWindows(ctx, &Sandbox{ID: "other-sandbox"})); n != 0 {
		t.Fatal("foreign browser exposed")
	}
	wrong := rows[0].id
	wrong.cookie++
	if e := c.macWindowAction(ctx, sb, wrong, true); !errors.Is(e, errClientWindowChanged) {
		t.Fatal("stale selection accepted")
	}
	wrong = rows[1].id
	wrong.box = "foreign"
	if e := c.macWindowAction(ctx, sb, wrong, false); !errors.Is(e, errClientWindowChanged) {
		t.Fatal("foreign window accepted")
	}
	r34must(t, c.macWindowAction(ctx, sb, rows[1].id, false))
	var tab struct{ TargetID string }
	r34must(t, json.Unmarshal(c.session.send("Target.createTarget", map[string]any{"url": "about:blank"}), &tab))
	if tab.TargetID == "" {
		t.Fatal("failed to create extra tab")
	}
	views, e := c.macWindowList(ctx)
	r34must(t, e)
	if len(views) != 2 {
		t.Fatalf("expected two browser windows after opening new tab, got %d", len(views))
	}
	var target, keep, old clientWindowID
	for i, v := range views {
		if len(v.tabs) == 2 {
			target = v.identity(sb, c.req)
			old = rows[i].id
		} else {
			keep = v.identity(sb, c.req)
		}
	}
	if old == target || target.box == "" || keep.box == "" {
		t.Fatal("new tab did not invalidate the previous close request")
	}
	if e := c.macWindowAction(ctx, sb, old, true); !errors.Is(e, errClientWindowChanged) {
		t.Fatal("old selection closed a changed window")
	}
	r34must(t, c.macWindowAction(ctx, sb, target, true))
	after := s.macBrowserWindows(ctx, sb)
	if len(after) != 1 || after[0].id != keep {
		t.Fatal("wrong browser window closed")
	}
	if e := c.macWindowAction(ctx, sb, target, true); !errors.Is(e, errClientWindowChanged) {
		t.Fatal("closed window accepted twice")
	}
	r34must(t, c.macWindowAction(ctx, sb, keep, false))
	t.Log("Verified single-window focus and multi-tab close, sibling preservation and stale selection rejection")
}
