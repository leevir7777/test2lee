package sbx

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	ole "github.com/go-ole/go-ole"
	"github.com/go-ole/go-ole/oleutil"
	"golang.org/x/sys/windows"
)

func fixtureGrant67() cliGrant {
	return cliGrant{host: "172.24.112.1", guest: "172.24.115.233", port: 52136,
		name:    "LeeSandbox-WSL-0123456789abcdef-00112233445566778899aabbccddeeff",
		program: `C:\Program Files\Lee Sandbox\runtime-assets\mihomo-windows-amd64.exe`, profiles: "public"}
}

func TestCLIWallPath67(t *testing.T) {
	self := trafficInstance{PID: os.Getpid(), StartedMS: liveDesktopStartMS(os.Getpid())}
	if process := cliProcessPath(self); process == "" || cliCorePath(process) == "" {
		t.Fatal("cannot resolve current executable")
	}
	self.StartedMS++
	if cliProcessPath(self) != "" {
		t.Fatal("reused PID")
	}
	root := t.TempDir()
	exe := filepath.Join(root, "AppData", "Local", "Programs", "李 白 · Lee Sandbox", "runtime-assets", "mihomo-windows-amd64.exe")
	if err := os.MkdirAll(filepath.Dir(exe), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exe, nil, 0600); err != nil {
		t.Fatal(err)
	}
	standard := cliCorePath(exe)
	if standard == "" || !strings.EqualFold(standard, cliCorePath(strings.ToLower(exe))) {
		t.Fatal("ordinary installation path")
	}
	in, _ := windows.UTF16PtrFromString(exe)
	buf := make([]uint16, 32768)
	if n, err := windows.GetShortPathName(in, &buf[0], uint32(len(buf))); err == nil && n > 0 && n < uint32(len(buf)) {
		short := windows.UTF16ToString(buf[:n])
		if !strings.EqualFold(standard, cliCorePath(short)) {
			t.Fatal("short name")
		}
		t.Log("verified 8.3 spelling distinct from canonical path", !strings.EqualFold(short, standard))
	}
	for _, path := range []string{"", "relative.exe", exe + ":stream.exe", exe + "%", filepath.Dir(exe), `\\server\dir\core.exe`, exe + "\nfoo"} {
		if cliCorePath(path) != "" {
			t.Fatal("invalid path accepted")
		}
	}
}

func TestCLIWallScope67(t *testing.T) {
	g := fixtureGrant67()
	for _, arg := range []string{"", "all", "Lee-Test-Wildcard%", "Lee-Test-Wildcard_", "CLI-quote'", "Lee-Test-\n"} {
		if cliSafeRuleName(arg) {
			t.Fatal("unsafe query")
		}
	}
	if !cliSafeRuleName(g.name) {
		t.Fatal("valid name")
	}
	for _, rollback := range []bool{false, true} {
		args, err := windows.DecomposeCommandLine(g.wallArgs(rollback))
		if err != nil {
			t.Fatal(err)
		}
		joined := "|" + strings.Join(args, "|") + "|"
		for _, want := range []string{"name=" + g.name, "dir=in", "protocol=TCP", "localip=" + g.host, "remoteip=" + g.guest, "localport=52136", "program=" + g.program, "profile=public"} {
			if !strings.Contains(joined, "|"+want+"|") {
				t.Fatal("missing scope", want)
			}
		}
		if rollback && (len(args) != 12 || args[2] != "delete") || !rollback && (len(args) != 16 || args[2] != "add" || !strings.Contains(joined, "|description="+g.marker()+"|")) {
			t.Fatal("operation mismatch", args)
		}
	}
	for _, vals := range [][]string{nil, {"Any"}, {"Internet"}, {"172.24.112.0/20"}, {"172.24.112.2-172.24.127.254"}, {"192.168.1.2", g.guest}, {"10.0.1.1-10.0.0.1"}} {
		if !cliAddressApplies(vals, g.guest) {
			t.Fatal("excluded possible block", vals)
		}
	}
	for _, vals := range [][]string{{"192.168.1.0/24"}, {"::1", "127.0.0.1"}, {"172.24.112.2-172.24.115.232"}, {"172.24.115.234/32"}} {
		if cliAddressApplies(vals, g.guest) {
			t.Fatal("unrelated block", vals)
		}
	}
	if !cliExactIPv4([]string{g.host + "/32"}, g.host) || cliExactIPv4([]string{g.host + "/20"}, g.host) || cliExactIPv4([]string{g.host, g.guest}, g.host) || cliExactIPv4([]string{g.guest}, g.host) {
		t.Fatal("address scope")
	}
	if !cliExactProfiles("public", 4) || cliExactProfiles("public", 0) || cliExactProfiles("private", 6) || cliExactProfiles("", 0) {
		t.Fatal("profile scope")
	}
	ready := cliProfile{1, 4, 1, 1}
	profiles := map[string]cliProfile{"Public": ready, "Domain": {1, -1, 1, -1}, "Private": ready}
	if profileDecision(profiles, "Public") != "eligible" || profileDecision(profiles) != "" {
		t.Fatal("unrelated profile")
	}
}

func TestCLIWallTransaction67(t *testing.T) {
	empty := cliWallView{known: true}
	newRule := cliWallView{known: true, id: "local-1"}
	active := cliWallView{known: true, id: "local-1", enforced: true}
	other := cliWallView{known: true, id: "local-2", enforced: true}
	if mergeCLIViews(newRule, active) != active || mergeCLIViews(newRule, other).known || mergeCLIViews(empty, active).known || mergeCLIViews(newRule, empty) != newRule {
		t.Fatal("store ownership")
	}
	for _, tc := range []struct {
		name      string
		reads     []cliWallView
		probe     bool
		failAt    int
		expected  string
		errorPart string
	}{
		{"applied", []cliWallView{empty, active}, true, 0, "add probe ", ""},
		{"merge delay", []cliWallView{empty, newRule, active}, true, 0, "add probe ", ""},
		{"existing", []cliWallView{active}, true, 0, "", "未添加"},
		{"unreadable", []cliWallView{{}}, true, 0, "", "未添加"},
		{"ambiguous", []cliWallView{empty, {}}, true, 0, "add ", "未自动删除"},
		{"refused", []cliWallView{empty}, true, 1, "add ", "拒绝"},
		{"not merged", []cliWallView{empty, newRule, newRule, newRule, empty}, false, 0, "add delete ", "已撤销"},
		{"still unreachable", []cliWallView{empty, active, active, empty}, false, 0, "add probe delete ", "已撤销"},
		{"replaced", []cliWallView{empty, active, other}, false, 0, "add probe ", "未自动删除"},
		{"rollback refused", []cliWallView{empty, active, active}, false, 2, "add probe delete ", "未确认撤销"},
		{"rollback uncertain", []cliWallView{empty, active, active, active}, false, 0, "add probe delete ", "无法核实撤销"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := fixtureGrant67()
			var calls string
			var n int
			op := cliWallOps{
				read: func(_ context.Context, got cliGrant) cliWallView {
					if got != g || len(tc.reads) == 0 {
						t.Fatal("unexpected read")
					}
					v := tc.reads[0]
					tc.reads = tc.reads[1:]
					return v
				},
				apply: func(got cliGrant, rollback bool) error {
					if got != g {
						t.Fatal("changed scope")
					}
					n++
					if rollback {
						calls += "delete "
					} else {
						calls += "add "
					}
					if n == tc.failAt {
						return errors.New("拒绝")
					}
					return nil
				},
				probe: func(context.Context) error {
					calls += "probe "
					if !tc.probe {
						return errCLIProbe
					}
					return nil
				},
			}
			err := runCLIWallTransaction(t.Context(), g, op)
			if calls != tc.expected || len(tc.reads) != 0 || (err == nil) != (tc.errorPart == "") || err != nil && !strings.Contains(err.Error(), tc.errorPart) {
				t.Fatalf("calls %q, remaining %d, err %v", calls, len(tc.reads), err)
			}
		})
	}
}

// No writes or elevation. Read only anonymous counts and a nonexistent
// randomly-named rule through the actual SWbem provider.
func TestLiveCLIStores67(t *testing.T) {
	if os.Getenv("LEE_QA_ACTIVE66") != "readonly" {
		t.Skip("read-only WMI inspection")
	}
	g := fixtureGrant67()
	g.name += "-" + randomHex(6)
	if v := readCLIWall(t.Context(), g); !v.known || v.id != "" || v.enforced {
		t.Fatal("absent rule must be distinguishable from incomplete read")
	}
	s := withActiveStore(t.Context(), func(store activeStore) string {
		if !store.rows("SELECT * FROM MSFT_NetFirewallRule WHERE Direction = 1 AND Enabled = 1 AND Action = 4", 0, 20000, func(rule *ole.IDispatch) bool {
			q := cliAssociations(rule)
			return q != "" && store.each(q+"Address", 1, func(a *ole.IDispatch) bool {
				if !cliPositiveFilter(a) {
					t.Log("negated or unspecified filter")
				}
				v, err := oleutil.GetProperty(a, "RemoteAddress")
				if err != nil {
					return false
				}
				defer v.Clear()
				if v.VT&ole.VT_ARRAY != 0 && v.Val != 0 {
					count, err := v.ToArray().TotalElements(1)
					got := len(cliStrings(a, "RemoteAddress"))
					t.Logf("Automation type %d, source filters %d/%d", uint16(v.VT), got, count)
					return err == nil && got == int(count)
				}
				return true
			})
		}) {
			return "failed"
		}
		return withCLIStore(t.Context(), "PersistentStore", func(local activeStore) string { return local.checkPrefix(g) })
	})
	if s != "eligible" {
		t.Fatal("nested local store", s)
	}
}
