package sbx

import (
	"bytes"
	"context"
	"github.com/leevir7777/Lee-sandbox/internal/sbxguest"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRC6WorkspaceToolsWSL(t *testing.T) {
	s, sb := r34Sandbox(t)
	ctx, cancel := context.WithTimeout(context.Background(), 75*time.Second)
	defer cancel()
	run := func(script string) string {
		out, e := s.runtime.Script(sb, script)
		if e != nil {
			t.Fatalf("guest %v: %.200s", e, out)
		}
		return strings.TrimSpace(out)
	}
	_, e := s.runtime.ensureHoldSession(sb)
	r34must(t, e)
	created, e := s.runtime.ensureHoldSession(sb)
	r34must(t, e)
	if created || !s.runtime.holdSessionOwned(sb) {
		t.Fatal("hold owner is not stable")
	}
	t.Log("B05 real WSL keepalive owned, second start reused the same owner")
	cwd := "/workspace/projects/中文 demo"
	run("set -e; mkdir -p " + shQuote(cwd) + "; echo lee-rc6 > " + shQuote(cwd+"/read.txt"))
	files, e := s.ListGuestFiles(ctx, sb.ID, cwd)
	r34must(t, e)
	data, e := s.ReadGuestFile(ctx, sb.ID, cwd+"/read.txt")
	r34must(t, e)
	if len(files) == 0 || strings.TrimSpace(data) != "lee-rc6" {
		t.Fatal("read failure")
	}
	p, e := s.HostPathFor(ctx, sb.ID, cwd+"/read.txt")
	r34must(t, e)
	if !strings.HasSuffix(p, "read.txt") {
		t.Fatal("editor path")
	}
	t.Log("A11 real guest file list, content and Windows editor path for Chinese/space directory")
	var out, stderr bytes.Buffer
	e = s.EnterWorkspace(ctx, sb.ID, cwd, false, false, nil, strings.NewReader("id -un; pwd; exit 0\n"), &out, &stderr)
	if e != nil || !strings.Contains(out.String(), cwd) || !strings.Contains(out.String(), "workspace") {
		t.Fatalf("shell %v %s %.140s", e, out.String(), stderr.String())
	}
	t.Log("A05 shell user, cwd, Unicode and spaces, no auto-start and exit OK")
	out.Reset()
	stderr.Reset()
	e = s.EnterWorkspace(ctx, sb.ID, cwd, false, true, []string{"--version"}, nil, &out, &stderr)
	if e != nil || !strings.Contains(out.String(), "Claude") {
		t.Fatalf("CLI %v %.160s", e, stderr.String())
	}
	t.Logf("E01 actual CLI: %.100s", strings.TrimSpace(out.String()))
	c := NewClaudeConfig()
	c.EnvVars = []ClaudeEnvVar{{Key: "LEE_RC6_SAMPLE", Value: "example 42"}}
	sb.SetClaudeConfig(c)
	r34must(t, s.runtime.InstallClaudeSettings(sb))
	if run("bash -lc 'printf %s \"$LEE_RC6_SAMPLE\"'") != "example 42" {
		t.Fatal("custom setting not loaded")
	}
	if run("stat -c '%U:%a' /workspace/.claude/settings.json") != "workspace:600" {
		t.Fatal("settings permissions")
	}
	sb.SetClaudeConfig(NewClaudeConfig())
	r34must(t, s.runtime.InstallClaudeSettings(sb))
	if run("bash -lc 'printf %s \"$LEE_RC6_SAMPLE\"'") != "" {
		t.Fatal("stale env")
	}
	t.Log("E02 settings applied to real login shell, owner and mode 0600 verified, reset OK")
	res, e := s.Resources(ctx, sb.ID)
	r34must(t, e)
	if !res.ActualAvailable || res.MemoryMB <= 0 || res.DiskTotalMB <= 0 || !strings.Contains(res.ConfiguredNote, "WSL2") {
		t.Fatalf("resource report %+v", res)
	}
	t.Logf("B10 measured guest CPU=%d memory=%dMiB disk=%dMiB; no per-distro hard limit claimed", res.CPUs, res.MemoryMB, res.DiskTotalMB)
	host := filepath.Join(s.Paths.Local, "synthetic-ssh")
	t.Setenv("LEE_SANDBOX_HOST_SSH", host)
	_, e = ensureAccountKey(filepath.Join(host, "rc6"))
	r34must(t, e)
	_, e = s.SetSSHSync(sb.ID, []string{"rc6.pub"}, false)
	r34must(t, e)
	r, e := s.SSHKeys(sb.ID)
	r34must(t, e)
	if r.SyncedCount != 1 {
		t.Fatal("not synced")
	}
	_, e = s.SetSSHSync(sb.ID, nil, false)
	r34must(t, e)
	r, e = s.SSHKeys(sb.ID)
	r34must(t, e)
	if r.SyncedCount != 0 {
		t.Fatal("not revoked")
	}
	_, e = s.SetGitIdentity(sb.ID, "Local QA", "qa@example.invalid")
	r34must(t, e)
	if run("git config --global --get user.name") != "Local QA" || run("git config --global --get user.email") != "qa@example.invalid" {
		t.Fatal("git identity")
	}
	t.Log("D05 guest public key sync and revocation, real Git user.name and user.email verified")
}
func TestRC6GuestNetworkWSL(t *testing.T) {
	s, sb := r34Sandbox(t)
	ports, e := s.Paths.EnsurePorts(sb.ID)
	r34must(t, e)
	r34must(t, s.ensureGuestProxyCredential(sb))
	r34must(t, s.runtime.InstallGuestAgent(sb))
	r34must(t, s.runtime.InstallGuestAgent(sb))
	cfg := NewGuestConfig(sb, ports, "192.0.2.1", ports.VMSocks+1)
	r34must(t, s.runtime.WriteGuestRuntimeConfig(sb, cfg))
	t.Log("B12 packaged guestd installed twice in disposable guest")
	// Never touch the shared Windows/WSL network namespace or the real hosts' rules.
	out, e := s.runtime.RootExec(sb, `set -eu
outer=$(readlink /proc/self/ns/net)
export outer
unshare --net -- bash -se <<'GUEST'
test "$(readlink /proc/self/ns/net)" != "$outer"
ip link set lo up
bin=/usr/local/libexec/lee-sandbox/guestd
config=/run/lee-sandbox/guest-runtime/config.json
test "$(stat -c %a "$config")" = 600
"$bin" firewall-sync --config "$config"
nft list chain inet lee_sandbox output >/tmp/rc6-rules
grep -q 'policy drop' /tmp/rc6-rules
grep -q 'dns-lockdown' /tmp/rc6-rules
test "$(grep -c 'comment "host-proxy-only"' /tmp/rc6-rules)" = 2
"$bin" daemon --config "$config" >/tmp/rc6d.log 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true' EXIT
sleep 2
kill -0 "$pid"
cp /var/lib/lee-sandbox/guest-runtime/state.json /tmp/rc6-fresh.json
"$bin" firewall-clear
if nft list table inet lee_sandbox >/dev/null 2>&1;then exit 1;fi
echo guest-ok
GUEST
`)
	if e != nil || !strings.Contains(out, "guest-ok") {
		t.Fatalf("isolated guestd %v %.220s", e, out)
	}
	b, e := s.runtime.RootExec(sb, "cat /tmp/rc6-fresh.json")
	r34must(t, e)
	state, e := sbxguest.ParseState([]byte(b))
	r34must(t, e)
	if reason := guestAgentReady(sb, state, time.Now()); reason != "" {
		t.Fatal(reason)
	}
	if guestAgentReady(sb, state, time.Now().Add(5*time.Minute)) == "" {
		t.Fatal("expired state accepted")
	}
	t.Log("B11 B13 B14 real guestd heartbeat, state round trip, stale rejection; C05 C06 C08 two peer ports, default drop and DNS rules installed and removed in private netns")
}
func TestRC6DiagnosticDownload(t *testing.T) {
	s := newV030Service(t)
	sb := NewSandbox("local-fixture")
	r34must(t, s.Store.CreateSandbox(sb))
	file, _, e := s.ExportDiagnostics(context.Background())
	r34must(t, e)
	z, e := diagnosticTestZIP(t, file)
	r34must(t, e)
	n := 0
	for _, f := range z.File {
		v, e := f.Open()
		r34must(t, e)
		b, e := io.ReadAll(v)
		v.Close()
		r34must(t, e)
		for _, secret := range []string{sb.RootPassword, sb.WorkspacePassword, "BEGIN OPENSSH PRIVATE KEY"} {
			if bytes.Contains(b, []byte(secret)) {
				t.Fatal("secret in diagnostic archive")
			}
		}
		n++
	}
	if n == 0 {
		t.Fatal("empty zip")
	}
	t.Logf("F06 C13 exported and inspected %d ZIP entries, no test passwords or private key blocks", n)
}
