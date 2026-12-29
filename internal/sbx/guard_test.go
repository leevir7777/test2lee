package sbx

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestParseEgressIP(t *testing.T) {
	cases := map[string]string{
		"129.146.127.112\n":                  "129.146.127.112",
		`{"ip":"203.0.113.9"}`:               "203.0.113.9",
		`{"ip": "203.0.113.9", "city": "X"}`: "203.0.113.9",
		"ip: 198.51.100.7 country: US":       "",
		"<html>no address here</html>":       "",
		"":                                   "",
		`{"ip":"not-an-ip"}`:                 "",
		"2001:db8::1":                        "2001:db8::1",
	}
	for body, want := range cases {
		if got := parseEgressIP(body); got != want {
			t.Errorf("parseEgressIP(%q) = %q, want %q", body, got, want)
		}
	}
}

func TestWriteGuardExpected(t *testing.T) {
	dir := t.TempDir()
	if err := WriteGuardExpected(dir, []string{" 129.146.127.112 ", "129.146.127.112", "bogus", ""}, 53430); err != nil {
		t.Fatalf("WriteGuardExpected: %v", err)
	}
	path := filepath.Join(guardExtensionDir(dir), GuardExpectedFile)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("expected file not written: %v", err)
	}
	var doc guardExpected
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("bad json: %v", err)
	}
	if len(doc.IPs) != 1 || doc.IPs[0] != "129.146.127.112" {
		t.Fatalf("ips = %v, want one deduped address", doc.IPs)
	}
	if doc.SocksPort != 53430 || doc.UpdatedAt == "" {
		t.Fatalf("doc = %+v, want socks_port and updated_at", doc)
	}

	// An empty list must stay an explicit empty array (guard shows unknown).
	if err := WriteGuardExpected(dir, nil, 0); err != nil {
		t.Fatalf("WriteGuardExpected(empty): %v", err)
	}
	raw, _ = os.ReadFile(path)
	doc = guardExpected{}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("bad json: %v", err)
	}
	if doc.IPs == nil || len(doc.IPs) != 0 {
		t.Fatalf("ips = %#v, want empty array not null", doc.IPs)
	}
}

func TestProbeSocksEgressIPRejectsBadPort(t *testing.T) {
	if got := ProbeSocksEgressIP(t.Context(), 0, 100); got != "" {
		t.Fatalf("ProbeSocksEgressIP(0) = %q, want empty", got)
	}
}
