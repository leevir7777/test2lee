package sbx

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestMacDesktopIdentityBoundaries(t *testing.T) {
	client, relay := "127.0.0.1:3456", "127.0.0.1:7834"
	right := "n" + client + "->" + relay + "\n"
	reverse := "n" + relay + "->" + client + "\n"
	if macDesktopPeerPID([]byte("p34\n"+reverse+"p42\n"+right), client, relay) != 42 ||
		macDesktopPeerPID([]byte("p34\n"+reverse), client, relay) != 0 ||
		macDesktopPeerPID([]byte("p34\n"+right+"p42\n"+right), client, relay) != 0 {
		t.Fatal("ambiguous local process mapping")
	}
	p := macTestDesktopPaths(t)
	file := filepath.Join(p.Local, "bad.zip")
	if e := os.WriteFile(file, []byte("untrusted archive"), 0600); e != nil {
		t.Fatal(e)
	}
	if !errors.Is(verifyMacDesktopArchive(context.Background(), file), errReleaseDigest) {
		t.Fatal("accepted an unverified archive")
	}
	if !desktopProfileSafe(p, "sb-a") {
		t.Fatal("new sandbox profile rejected")
	}
	if e := os.MkdirAll(p.BrowserDir("sb-a"), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(p.Roaming, macDesktopHome(p, "sb-a")); e != nil {
		t.Fatal(e)
	}
	if desktopProfileSafe(p, "sb-a") {
		t.Fatal("linked profile accepted")
	}
}

func macTestDesktopPaths(t *testing.T) Paths {
	t.Helper()
	root, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	p := Paths{Local: filepath.Join(root, "local"), Roaming: filepath.Join(root, "settings")}
	for _, dir := range []string{macDesktopRoot(p.Local), p.Roaming} {
		if e := os.MkdirAll(filepath.Dir(dir), 0700); e != nil {
			t.Fatal(e)
		}
	}
	if e := os.MkdirAll(p.Roaming, 0700); e != nil {
		t.Fatal(e)
	}
	return p
}

// Run the same Seatbelt policy with a deterministic, loopback-only probe.
// No failed policy application may be mistaken for a successful block.
func checkMacDesktopNetworkPolicy(t *testing.T, cmd *exec.Cmd, allowed int) {
	t.Helper()
	blocked, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer blocked.Close()
	check := func(port int) error {
		n := 0
		for i, arg := range cmd.Args {
			if arg == "-p" {
				n = i + 2
				break
			}
		}
		if n == 0 {
			t.Fatal("missing OS policy")
		}
		args := append([]string{}, cmd.Args[1:n]...)
		args = append(args, "/usr/bin/nc", "-4", "-z", "-w", "2", "127.0.0.1", strconv.Itoa(port))
		probe := exec.Command(cmd.Path, args...)
		probe.Env = cmd.Env
		probe.Dir = cmd.Dir
		return probe.Run()
	}
	if e := check(allowed); e != nil {
		t.Fatalf("macOS policy rejected the assigned relay: %v", e)
	}
	if check(blocked.Addr().(*net.TCPAddr).Port) == nil {
		t.Fatal("macOS policy admitted an unrelated loopback port")
	}
}

// Native, opt-in CI only. The one external transfer is the pinned public
// archive. No user credentials, real sandbox, or external proxy is used.
func TestMacDesktopOfficial(t *testing.T) {
	if os.Getenv("LEE_TEST_MAC_DESKTOP") != "1" || os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("RUNNER_OS") != "macOS" {
		t.Skip("opt-in macOS Actions only")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	p := macTestDesktopPaths(t)
	client := downloadClient()
	defer client.CloseIdleConnections()
	archive := filepath.Join(p.Local, macDesktopArchive)
	if e := downloadMacDesktop(ctx, client, archive, func(string) {}); e != nil {
		t.Fatal(e)
	}
	st, e := importMacDesktop(ctx, archive, macDesktopRoot(p.Local))
	if e != nil || !st.packageReady() {
		t.Fatalf("official package %s: %v", macDesktopVersion, e)
	}
	t.Logf("Official universal ZIP %s, SHA-256 and Anthropic signature verified", st.Version)
	port, seen := localDesktopSOCKS(t, true)
	tunnel, e := newDesktopTunnel(port)
	if e != nil {
		t.Fatal(e)
	}
	defer tunnel.Close()
	launch := &desktopLaunchSettings{lang: "en-US", timezone: "UTC", socks: port}
	cmd, profile, e := macDesktopCommand(p, "ci-app", st, launch, tunnel)
	if e != nil {
		t.Fatal(e)
	}
	other, profile2, e := macDesktopCommand(p, "ci-other", st, launch, tunnel)
	if e != nil || profile2 == profile || other.Dir == cmd.Dir {
		t.Fatal("profile isolation failed")
	}
	for _, v := range cmd.Env {
		if strings.HasPrefix(v, "GITHUB_") || strings.HasPrefix(v, "NODE_") || strings.HasPrefix(v, "DYLD_") {
			t.Fatal("launch environment inherited host variables")
		}
	}
	checkMacDesktopNetworkPolicy(t, cmd, tunnel.listener.Addr().(*net.TCPAddr).Port)
	t.Log("OS policy admitted the assigned loopback relay and rejected an unrelated listener")
	owner, e := startMacDesktop(ctx, cmd, profile, st.Exe)
	if e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait(); close(done) }()
	defer func() {
		select {
		case <-done:
			return
		default:
		}
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-done:
		case <-time.After(6 * time.Second):
			if owner.owns() {
				_ = cmd.Process.Kill()
			}
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Error("official process did not exit")
			}
		}
	}()
	if !owner.owns() || ownsDesktopProcess(owner.pid, owner.started+1, profile, st.Exe) || ownsDesktopProcess(owner.pid, owner.started, profile2, st.Exe) {
		t.Fatal("unexpected instance identity")
	}
	tunnel.start(owner.peer, func(context.Context) bool { return true })
	select {
	case <-seen:
		if !owner.owns() || tunnel.vendor.Load() < 1 {
			t.Fatal("vendor connection not scoped to launched app")
		}
		t.Log("Confirmed signed app, PID/profile and vendor TLS initiation through isolated local relay. Browser sign-in and live service not tested.")
	case e := <-done:
		t.Fatalf("signed Claude exited before a vendor CONNECT: %v", e)
	case <-time.After(50 * time.Second):
		t.Fatal("no vendor TLS initiation on this sandbox's fake SOCKS relay")
	}
}
