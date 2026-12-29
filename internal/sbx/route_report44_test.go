package sbx

import (
	"encoding/json"
	"testing"
)

func TestRouteReport44(t *testing.T) {
	s := newFeatureService(t)
	s.Paths.Roaming = t.TempDir()
	eg := faultInjectCreateEgress(t, s, "fixture", "trojan://fixture@node.invalid:443#fixture", "")
	sb := newFeatureSandbox(t, s, eg.ID)
	for _, kernel := range []string{KernelSingbox, KernelClash} {
		if err := s.Store.SetSetting(kernelSettingKey(sb.ID), kernel); err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			status Status
			want   string
		}{
			{StatusStopped, "stopped"}, {StatusRunning, "unverified"}, {StatusError, "unverified"}, {StatusUnknown, "unverified"},
		} {
			sb.Status = tc.status
			if err := s.Store.SaveSandbox(sb); err != nil {
				t.Fatal(err)
			}
			lines, err := s.Lines(sb.ID)
			if err != nil || lines.RouteState != tc.want || lines.Active != eg.ID || len(lines.Lines) != 1 || !lines.Lines[0].Active {
				t.Fatal("stored line and route state must remain separate", tc, err)
			}
			nodes, err := s.Nodes(sb.ID)
			if err != nil || nodes.RouteState != tc.want || nodes.Running != (tc.status == StatusRunning) || nodes.Selected == "" || len(nodes.Nodes) != 1 || !nodes.Nodes[0].Active || nodes.Nodes[0].EgressID != eg.ID {
				t.Fatal("stored node and route state must remain separate", tc, err)
			}
			for _, report := range []any{lines, nodes} {
				data, err := json.Marshal(report)
				var decoded struct {
					RouteState string `json:"route_state"`
				}
				if err != nil || json.Unmarshal(data, &decoded) != nil || decoded.RouteState != tc.want {
					t.Fatal("missing or incorrect route_state")
				}
			}
		}
	}
	if reportRouteState(StatusRunning, true) != "verified" || reportRouteState(StatusStopped, true) != "stopped" || reportRouteState(StatusError, true) != "unverified" {
		t.Fatal("verification must be tied to a running sandbox")
	}
}
