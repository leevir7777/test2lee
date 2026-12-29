package sbx

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
)

func TestNetworkRestart52NewProcessCannotRestoreOldExit(t *testing.T) {
	s := newV030Service(t)
	sb := NewSandbox("monitor")
	sb.Status = StatusRunning
	r34must(t, s.Store.CreateSandbox(sb))
	order, err := s.Store.nextMonitorOrder(t.Context())
	r34must(t, err)
	prior := ExitSandboxReport{SandboxID: sb.ID, SampleOrder: order, OK: true, Status: rc7StatusHealthy, CheckedTimezone: sb.Timezone, CheckedLocale: sb.Locale, IP: "192.0.2.1", Surfaces: map[string]ExitSurfaceStatus{}}
	r := ExitMonitorReport{BySandbox: map[string]ExitSandboxReport{sb.ID: prior, "other": {OK: true, IP: "192.0.2.2"}}}
	data, err := json.Marshal(r)
	r34must(t, err)
	r34must(t, s.Store.SetSetting(exitMonitorStateKey, string(data)))
	r34must(t, s.expireNetworkEvidence(context.Background(), sb))
	other, err := OpenStore(filepath.Join(s.Paths.Local, "state.db"))
	r34must(t, err)
	defer other.Close()
	later := &Service{Paths: s.Paths, Store: other}
	raw, err := later.exitMonitorStateRaw()
	r34must(t, err)
	if v := raw.BySandbox["other"]; !v.OK || v.IP != "192.0.2.2" {
		t.Fatal("unrelated entry changed")
	}
	v := later.GetExitMonitorReport().BySandbox[sb.ID]
	if v.Status != rc7StatusNotVerified || v.OK || v.IP != "" || len(v.Surfaces) != 0 || v.SampleOrder <= order {
		t.Fatal("old success survived")
	}
	next, err := other.nextMonitorOrder(t.Context())
	r34must(t, err)
	if next <= v.SampleOrder {
		t.Fatal("new measurements blocked")
	}
}
