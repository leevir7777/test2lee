package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestLimaArmResumptionChecksAllExports(t *testing.T) {
	const home = "/qa/home"
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	a := DirMount{HostPath: home + "/项目 one", ReadOnly: true}
	b := DirMount{HostPath: home + "/Code"}
	share := func(m DirMount) map[string]any {
		target, err := limaPathUnder(m.HostPath, home)
		if err != nil {
			t.Fatal(err)
		}
		return map[string]any{"location": m.HostPath, "mountPoint": target, "writable": !m.ReadOnly}
	}
	makeConfig := func(items ...map[string]any) []byte {
		if items == nil {
			items = []map[string]any{}
		}
		data, err := json.Marshal(items)
		if err != nil {
			t.Fatal(err)
		}
		return []byte("vmType: vz\nmountType: virtiofs\nmounts: " + string(data))
	}
	changed := share(a)
	changed["mountPoint"] = "/mnt/lee/wrong"
	unknown := share(a)
	unknown["extra"] = true
	for _, tc := range []struct {
		name   string
		config []byte
		wanted []DirMount
		valid  bool
	}{
		{"empty", makeConfig(), nil, true},
		{"reordered", makeConfig(share(b), share(a)), []DirMount{a, b}, true},
		{"last removed", makeConfig(share(a)), nil, false},
		{"extra share", makeConfig(share(b), share(a)), []DirMount{a}, false},
		{"missing share", makeConfig(share(a)), []DirMount{a, b}, false},
		{"repeated", makeConfig(share(a), share(a)), []DirMount{a, b}, false},
		{"write upgrade", makeConfig(share(DirMount{HostPath: a.HostPath})), []DirMount{a}, false},
		{"write removed", makeConfig(share(DirMount{HostPath: b.HostPath, ReadOnly: true})), []DirMount{b}, false},
		{"moved mount", makeConfig(changed), []DirMount{a}, false},
		{"extra option", makeConfig(unknown), []DirMount{a}, false},
		{"missing list", []byte("vmType: vz"), nil, false},
		{"unexpected driver", []byte(strings.Replace(string(makeConfig(share(a))), "virtiofs", "9p", 1)), []DirMount{a}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := checkLimaArmExports(tc.config, tc.wanted); (err == nil) != tc.valid {
				t.Fatal("unexpected export decision", err)
			}
		})
	}
}

func TestLimaArmMountProgramSelection(t *testing.T) {
	for _, op := range []string{"ensure", "check", "remove"} {
		for _, tag := range []string{"", "lima-0000000000000001"} {
			script := guestMountScriptTagged(op, "/mnt/lee/test", "/workspace/project", true, tag)
			if strings.Contains(script, "os.initgroups(") != (limaARMGuest && tag != "" && op != "remove") {
				t.Fatal("unexpected permission check", op, tag)
			}
			if strings.Count(script, "/usr/bin/python3") != 1 {
				t.Fatal("extra permission process")
			}
		}
	}
}

func TestLimaArmMountPermissionLogic(t *testing.T) {
	python := "/usr/bin/python3"
	if runtime.GOOS == "windows" {
		python, _ = exec.LookPath("python.exe")
		if python == "" || strings.Contains(strings.ToLower(python), "windowsapps") {
			t.Skip("requires local Python")
		}
	}
	program := limaArmMountProgram(501)
	for _, forbidden := range []string{"os.chown(", "os.chmod(", "usermod", "subprocess."} {
		if strings.Contains(program, forbidden) {
			t.Fatal("unexpected guest change", forbidden)
		}
	}
	// Parse the entire program but exercise only the permission callback with
	// synthetic descriptors and account lookups. No OS credentials are changed.
	const check = `
import sys,types
script=sys.stdin.buffer.read().decode("utf-8")
compile(script,'guest-mount','exec')
handler=script[script.index("import pwd"):script.rindex("try:\n    run()")]
def exercise(uid,ro,read,write,mode,expect,same_dir=True):
    calls=[]
    def note(*args):
        calls.append(args)
    def refuse(msg):
        raise ValueError(msg)
    def opened(dst):
        assert calls==[("workspace",501), (501,), (501,)]
        return 2 if same_dir else 3
    account=types.SimpleNamespace(pw_name="workspace",pw_gid=501,pw_uid=uid)
    sys.modules["pwd"]=types.SimpleNamespace(getpwnam=lambda name:account)
    fake=types.SimpleNamespace(initgroups=note,setgid=note,setuid=note,getresuid=lambda:(uid,)*3,
          access=lambda p,m,dir_fd: read if m==5 else write,R_OK=4,X_OK=1,W_OK=2)
    scope=dict(os=fake,ro=ro,done=note,refuse=refuse,open_dir=opened,
               dst="/workspace/test",same=lambda a,b:a==b,readonly=lambda d:mode)
    try:
        exec(handler,scope)
        scope["mounted"](2)
    except ValueError:
        assert not expect and (uid==501 or not calls)
    else:
        assert expect and calls[-1]==("mounted",)
exercise(501,True,True,False,True,True)
exercise(501,False,True,True,False,True)
exercise(502,False,True,True,False,False)
exercise(501,False,True,False,False,False)
exercise(501,True,False,False,True,False)
exercise(501,True,True,True,True,False)
exercise(501,True,True,False,False,False)
exercise(501,False,True,True,False,False,False)
`
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, python, "-I", "-S", "-B", "-c", check)
	cmd.Stdin = strings.NewReader(program)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("guest permission simulation: %v: %s", err, out)
	}
}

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
