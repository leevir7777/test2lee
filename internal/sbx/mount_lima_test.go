package sbx

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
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

func TestLimaMountAliasesAndAncestors(t *testing.T) {
	const home = "/Users/fixture"
	choice := func(name, id string, ro bool) DirMount {
		return DirMount{HostPath: home + name, RealSource: home + name, SourceID: id, ReadOnly: ro}
	}
	read := choice("/Project", "root", true)
	child := choice("/project/Documents/Src", "child", false)
	sources := map[string]string{
		"/Project": "root", "/project": "root", "/project/Documents": "parent",
		"/project/Documents/Src": "child", "/Project/Other": "other",
		"/Café": "unicode", "/Cafe\u0301": "unicode", "/Cafe\u0301/Src": "sub",
	}
	id := func(dir string) (string, error) {
		val, ok := sources[strings.TrimPrefix(dir, home)]
		if !ok {
			return "", os.ErrNotExist
		}
		return val, nil
	}
	for _, tc := range []struct {
		name  string
		items []DirMount
	}{
		{"duplicate", []DirMount{read, choice("/project", "root", false)}},
		{"writable-child", []DirMount{read, child}},
		{"reverse-order", []DirMount{child, read}},
		{"writable-parent", []DirMount{choice("/Project", "root", false), choice("/project/Documents/Src", "child", true)}},
		{"normalization-alias", []DirMount{choice("/Café", "unicode", true), choice("/Cafe\u0301/Src", "sub", false)}},
		{"missing-parent", []DirMount{choice("/Gone/Src", "child", true)}},
		{"missing-identity", []DirMount{choice("/Project", "", false)}},
		{"replaced", []DirMount{choice("/Project", "old", true)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := checkLimaMountIdentities(home, tc.items, id); !errors.Is(err, ErrInvalid) {
				t.Fatal("unsafe identity set accepted", err)
			}
		})
	}
	// The parent identified through a second spelling is no longer selected.
	// Its children can be shared independently with different permissions.
	if err := checkLimaMountIdentities(home, []DirMount{child, choice("/Project/Other", "other", true)}, id); err != nil {
		t.Fatal("distinct subdirectories blocked", err)
	}
	sources["/project"] = "different"
	if err := checkLimaMountIdentities(home, []DirMount{read, child}, id); err != nil {
		t.Fatal("case-sensitive volume should preserve distinct folders", err)
	}
	if err := checkLimaMountIdentities(home, nil, id); err != nil {
		t.Fatal("could not revoke all grants", err)
	}
}

func TestLimaMountRealDirectoryAlias(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "windows" {
		t.Skip("requires native directory identities")
	}
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	upper, lower := filepath.Join(base, "Project"), filepath.Join(base, "project")
	if err := os.MkdirAll(filepath.Join(upper, "Documents"), 0700); err != nil {
		t.Fatal(err)
	}
	a, err := os.Stat(upper)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.Stat(lower)
	if os.IsNotExist(err) {
		t.Skip("case-sensitive volume")
	}
	if err != nil || !os.SameFile(a, b) {
		t.Fatal("fixture paths must resolve to the same directory", err)
	}
	const home = "/Users/fixture"
	identity := func(dir string) (string, error) {
		rel := strings.TrimPrefix(dir, home+"/")
		if !filepath.IsLocal(rel) {
			return "", ErrInvalid
		}
		return mountDirectoryID(filepath.Join(base, filepath.FromSlash(rel)))
	}
	project, docs := home+"/Project", home+"/project/Documents"
	rootID, err := identity(project)
	if err != nil {
		t.Fatal(err)
	}
	docID, err := identity(docs)
	if err != nil {
		t.Fatal(err)
	}
	if strings.HasPrefix(docs, project+"/") || rootID == docID {
		t.Fatal("fixture must require parent identity checks")
	}
	roots := []DirMount{
		{HostPath: project, RealSource: project, SourceID: rootID, ReadOnly: true},
		{HostPath: docs, RealSource: docs, SourceID: docID},
	}
	if err := checkLimaMountIdentities(home, roots, identity); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "嵌套") {
		t.Fatal("same parent identity was not recognized", err)
	}
	if err := checkLimaMountIdentities(home, roots[1:], identity); err != nil {
		t.Fatal("removing the conflicting row should allow repair", err)
	}
}
