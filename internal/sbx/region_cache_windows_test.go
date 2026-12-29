//go:build windows

package sbx

import "testing"

func TestRegion46Cache(t *testing.T) {
	s, sb, _ := desktop30Fixture(t)
	v := ExitIPInfo{SandboxID: sb.ID, EgressID: sb.CustomEgressID, IP: "8.8.8.8", Source: "sandbox-strict", OK: true, Status: "healthy", CountryCode: "JP"}
	publish := func() ExitIPInfo {
		ticket, _ := s.beginExitRead(t.Context(), sb)
		shown, ok := s.publishExitRead(t.Context(), sb, ticket, v)
		if !ok {
			t.Fatal("not published")
		}
		return shown
	}
	if publish().CountryCode != "JP" {
		t.Fatal("initial country")
	}
	v.CountryCode = ""
	v.Diagnostics = &NodeDiagnostics{Region: &RegionCheck{State: "disputed"}}
	if publish().CountryCode != "" {
		t.Fatal("disputed flag")
	}
	v.Diagnostics = nil
	if publish().CountryCode != "" {
		t.Fatal("restored disputed country")
	}
}
