package sbx

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestInspectorGuardScope(t *testing.T) {
	good := cliGrant{
		name: "LeeSandbox-WSL-0123456789abcdef", host: "172.20.0.1", guest: "172.20.0.42", port: 54321,
		process: trafficInstance{PID: os.Getpid() + 1, StartedMS: 1},
	}
	if !cliInspectorScope(good) {
		t.Fatal("valid scope")
	}
	for _, v := range []string{"", "LeeSandbox-WSL-0123456789ABCDEF", good.name + "-", good.name + "\n", "a" + good.name, good.name[:len(good.name)-1]} {
		g := good
		g.name = v
		if cliInspectorScope(g) {
			t.Fatal("untrusted name")
		}
	}
	for _, v := range []int{-1, 0, 80, 1023, 65536} {
		g := good
		g.port = v
		if cliInspectorScope(g) {
			t.Fatal("invalid port")
		}
	}
	for _, v := range []string{"", "0.0.0.0", "127.0.0.1", "8.8.8.8", "172.20.0.42/32", "::ffff:172.20.0.42", "172.20.0.1,172.21.0.1"} {
		g := good
		g.guest = v
		if cliInspectorScope(g) {
			t.Fatal("invalid source")
		}
		g = good
		g.host = v
		if cliInspectorScope(g) {
			t.Fatal("invalid destination")
		}
	}
	for _, p := range []trafficInstance{{}, {-1, 1}, {os.Getpid(), 1}, {44, 0}} {
		g := good
		g.process = p
		if cliInspectorScope(g) {
			t.Fatal("invalid process")
		}
	}
	g := good
	g.guest = g.host
	if cliInspectorScope(g) {
		t.Fatal("same endpoint")
	}
}

func TestInspectorGuardPaths(t *testing.T) {
	const install = `C:\Program Files\李 白\Lee Sandbox`
	const local = `C:\Users\test\AppData\Local`
	const bin = install + `\runtime-assets\`
	const tools = local + `\LeeSandbox\host-tools\sing-box\`
	for _, n := range []string{"sing-box", "mihomo"} {
		for _, p := range []string{bin + n + ".exe", bin + n + "-windows-amd64.exe", tools + n + ".exe", tools + n + `\` + n + ".exe"} {
			if a, ok := cliInspectorExpected(p, install, local); !ok || a.name != n {
				t.Fatal("managed core not recognized", n)
			}
		}
	}
	for _, p := range []string{
		"", `\\server\runtime-assets\mihomo.exe`, `C:\elsewhere\runtime-assets\mihomo.exe`,
		tools + `..\sing-box\mihomo.exe`, tools + `mihomo\sing-box.exe`, tools + "mihomo-windows-amd64.exe",
		bin + `other\mihomo.exe`, bin + "xray-windows-amd64.exe", bin + "mihomo.exe:alt.exe", bin + "mihomo.exe.",
		bin + "mihomo", bin + "mihomo.exe\r", bin + "other.exe", install + `\mihomo.exe`,
	} {
		if _, ok := cliInspectorExpected(p, install, local); ok {
			t.Fatal("untrusted executable layout")
		}
	}
}

func TestInspectorGuardImage(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "runtime-assets")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	content := []byte("inert fixture")
	p := filepath.Join(dir, "mihomo.exe")
	if err := os.WriteFile(p, content, 0600); err != nil {
		t.Fatal(err)
	}
	p = cliCorePath(p)
	if p == "" {
		t.Fatal("cannot canonicalize fixture")
	}
	fixture := cliInspectorAsset{"mihomo", fmt.Sprintf("%x", sha256.Sum256(content)), int64(len(content))}
	expect := func(path string, a cliInspectorAsset, ok bool) {
		t.Helper()
		f := cliInspectorImage(path, path, a)
		if f != nil {
			f.Close()
		}
		if (f != nil) != ok {
			t.Fatalf("image verdict, expected %v", ok)
		}
	}
	expect(p, fixture, true)
	if f := cliInspectorImage(p, filepath.Join(dir, "other.exe"), fixture); f != nil {
		f.Close()
		t.Fatal("accepted a different program as the process image")
	}
	expect(p, cliInspectorAssets[0], false)
	bad := fixture
	bad.digest = cliInspectorAssets[0].digest
	expect(p, bad, false)
	alias := filepath.Join(filepath.Dir(filepath.Dir(p)), "alias")
	if err := os.Symlink(filepath.Dir(p), alias); err == nil {
		expect(filepath.Join(alias, "mihomo.exe"), fixture, false)
	}
	link := filepath.Join(dir, "alias.exe")
	if err := os.Link(p, link); err != nil {
		t.Fatal(err)
	}
	expect(p, fixture, false)
}

func TestInspectorGuardPackage(t *testing.T) {
	bin := os.Getenv("LEE_QA_GUARD_BIN")
	if bin == "" {
		t.Skip("opt-in installed package validation")
	}
	for _, a := range cliInspectorAssets {
		path := cliCorePath(filepath.Join(bin, a.name+"-windows-amd64.exe"))
		if path == "" {
			t.Fatal("package missing", a.name)
		}
		f := cliInspectorImage(path, path, a)
		if f == nil {
			t.Fatal("unexpected package asset", a.name)
		}
		f.Close()
	}
}

// Explicit read-only inspection. No process launch, network request, UAC
// invocation or firewall operation. No raw local path or address is logged.
func TestInspectorGuardLive(t *testing.T) {
	items := strings.Fields(os.Getenv("LEE_QA_GUARD_LIVE"))
	if len(items) == 0 {
		t.Skip("opt-in active proxy verification")
	}
	local := t.TempDir()
	for i, raw := range items {
		v := strings.Split(raw, "|")
		if len(v) != 4 {
			t.Fatal("invalid fixture")
		}
		pid, _ := strconv.Atoi(v[0])
		port, _ := strconv.Atoi(v[2])
		proc := trafficInstance{pid, liveDesktopStartMS(pid)}
		g := cliGrant{host: v[1], guest: v[3], port: port, process: proc, program: cliCorePath(cliProcessPath(proc)), name: "LeeSandbox-WSL-0123456789abcdef"}
		install := filepath.Dir(filepath.Dir(g.program))
		if g.program == "" || !cliInspectorGuardAt(g, install, local) {
			t.Fatalf("installed listener %d rejected", i+1)
		}
		if cliInspectorGuardAt(g, local, local) || cliInspectorGuard(g) {
			t.Fatal("different installation accepted")
		}
		stale := g
		stale.process.StartedMS++
		if cliInspectorGuardAt(stale, install, local) {
			t.Fatal("stale process accepted")
		}
		t.Logf("listener %d verified in its own installation; foreign and stale rejected", i+1)
	}
}
