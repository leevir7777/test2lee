package sbx

import (
	"strings"
	"testing"
)

func TestLimaSharePath(t *testing.T) {
	const base = "/Users/test"
	const project = base + "/样例 项目"
	a, err := limaPathUnder(project, base)
	b, err2 := limaPathUnder(project+"2", base)
	if err != nil || err2 != nil || a == b || !strings.HasPrefix(a, "/mnt/lee/") || len(a) != len("/mnt/lee/")+32 {
		t.Fatal("mount alias")
	}
	for _, dir := range []string{"/", base, base + "2/demo", project + "/../secrets", base + "/Library/Keychains", base + "/.ssh", project + "/.git", project + "/{{.User}}", project + "\n", project + "//a", "relative"} {
		if _, e := limaPathUnder(dir, base); e == nil {
			t.Error(dir)
		}
	}
}

func TestLimaMountEditRequiresVerifiedStop(t *testing.T) {
	sb := NewSandbox("mount-recovery")
	name := sb.DistroName()
	for _, tc := range []struct {
		label     string
		state     RuntimeState
		inventory map[string]bool
		allow     bool
	}{
		{"new sandbox", RuntimeAbsent, map[string]bool{}, true},
		{"verified stopped", RuntimeInstalled, map[string]bool{name: false}, true},
		{"other machine running", RuntimeInstalled, map[string]bool{name: false, "other": true}, true},
		{"stale stopped row", RuntimeInstalled, map[string]bool{name: true}, false},
		{"missing registration", RuntimeInstalled, map[string]bool{}, false},
		{"missing directory", RuntimeAbsent, map[string]bool{name: false}, false},
		{"unknown placement", RuntimeUnknown, map[string]bool{name: false}, false},
		{"failed inventory", RuntimeAbsent, nil, false},
	} {
		t.Run(tc.label, func(t *testing.T) {
			if (limaMountEditAllowed(sb, tc.state, tc.inventory) == nil) != tc.allow {
				t.Fatal("incorrect mount edit decision")
			}
		})
	}
	sb.Status = StatusUnknown
	if limaMountEditAllowed(sb, RuntimeInstalled, map[string]bool{name: false}) == nil {
		t.Fatal("accepted an uncertain sandbox state")
	}
}

func TestLimaMappingIdentityAndSettings(t *testing.T) {
	const dir = "/Users/test/project"
	const id = "darwin:3:14:15:92"
	m := DirMount{HostPath: dir, RealSource: dir, SourceID: id}
	if !limaSourceMatches(m, dir, id) || limaSourceMatches(m, dir, id+"1") || limaSourceMatches(m, strings.ToUpper(dir), id) {
		t.Fatal("incorrect directory identity")
	}
	m.SourceID = ""
	if limaSourceMatches(m, dir, id) || limaSourceMatches(m, dir, "") {
		t.Fatal("missing source identity accepted")
	}
	s := newFeatureService(t)
	if mounts, err := s.readMounts("test"); err != nil || len(mounts) != 0 {
		t.Fatal("new sandbox with no mapping", err)
	}
	for _, raw := range []string{"[", "null", "{}", " "} {
		if err := s.Store.SetSetting(mountsKey+"test", raw); err != nil {
			t.Fatal(err)
		}
		if _, err := s.readMounts("test"); err == nil {
			t.Fatal("damaged mapping mistaken for explicit unshare")
		}
	}
}
