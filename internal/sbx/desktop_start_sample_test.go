package sbx

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestDesktopLaunchProof58(t *testing.T) {
	sb := &Sandbox{Locale: "en_US.UTF-8", Timezone: "America/Los_Angeles"}
	ev := desktopRouteEvidence{
		Running: true, MainPID: 40, MainStarted: 53, Locale: "en-US", StartTimezone: sb.Timezone,
		recordedRoute: "secret-key", observedRoute: "secret-key", Matches: 2,
		ClientRouteStats: ClientRouteStats{DeltaOnly: true, Verified: true, Vendor: 3, Received: 128, Samples: 20},
	}
	proof := func(v desktopRouteEvidence) *DesktopLaunchSample {
		return desktopLaunchProof(sb, 40, 53, "secret-key", v)
	}
	got := proof(ev)
	if got == nil || got.Samples != 20 || got.Bytes != 128 || got.Matches != 2 || got.CheckedAt == "" ||
		got.epoch != desktopSampleEpoch("secret-key", 40, 53) {
		t.Fatal("matching launch should have its own receipt")
	}
	b, err := json.Marshal(got)
	if err != nil || strings.Contains(string(b), got.epoch) || strings.Contains(string(b), "secret-key") {
		t.Fatal("private epoch exposed")
	}
	for name, edit := range map[string]func(*desktopRouteEvidence){
		"other process":        func(v *desktopRouteEvidence) { v.MainPID++ },
		"pid reuse":            func(v *desktopRouteEvidence) { v.MainStarted++ },
		"exited":               func(v *desktopRouteEvidence) { v.Running = false },
		"wrong profile locale": func(v *desktopRouteEvidence) { v.Locale = "zh-CN" },
		"new time zone":        func(v *desktopRouteEvidence) { v.StartTimezone = "Asia/Shanghai" },
		"route changed":        func(v *desktopRouteEvidence) { v.observedRoute = "other" },
		"receipt missing":      func(v *desktopRouteEvidence) { v.recordedRoute = "" },
		"lifetime counts":      func(v *desktopRouteEvidence) { v.DeltaOnly = false },
		"no replies":           func(v *desktopRouteEvidence) { v.Received = 0 },
		"incomplete":           func(v *desktopRouteEvidence) { v.Unavailable = true },
		"unverified":           func(v *desktopRouteEvidence) { v.Verified = false },
		"direct":               func(v *desktopRouteEvidence) { v.Outside++ },
		"wrong local":          func(v *desktopRouteEvidence) { v.OtherLoopback++ },
		"conflict":             func(v *desktopRouteEvidence) { v.Conflict = true },
		"unpaired":             func(v *desktopRouteEvidence) { v.Vendor = 1 },
	} {
		v := ev
		edit(&v)
		if proof(v) != nil {
			t.Error(name)
		}
	}
}

func TestDesktopLaunchSample58DiscardStored(t *testing.T) {
	s := newV030Service(t)
	report := ExitMonitorReport{BySandbox: map[string]ExitSandboxReport{
		"sample": {Surfaces: map[string]ExitSurfaceStatus{rc7SurfaceClaudeDesktop: {
			ID: rc7SurfaceClaudeDesktop, MatchedConnections: 1,
			LaunchSample: &DesktopLaunchSample{CheckedAt: now(), Matches: 5, Bytes: 100, Samples: 10},
		}}},
	}}
	data, err := json.Marshal(report)
	if err != nil || !strings.Contains(string(data), "launch_sample") {
		t.Fatal("invalid fixture")
	}
	if err = s.Store.SetSetting(exitMonitorStateKey, string(data)); err != nil {
		t.Fatal(err)
	}
	loaded, err := s.exitMonitorStateRaw()
	st := loaded.BySandbox["sample"].Surfaces[rc7SurfaceClaudeDesktop]
	if err != nil || st.LaunchSample != nil || st.MatchedConnections != 1 {
		t.Fatal("persisted startup sample survived or manual data changed")
	}
}

func TestDesktopLaunchSample58Close(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &Service{desktops: map[string]*DesktopSession{"box": {stopSampling: cancel}}}
	s.closeDesktopSampling()
	if ctx.Err() == nil || !s.samplingClosed {
		t.Fatal("desktop sampler was not cancelled")
	}
}
