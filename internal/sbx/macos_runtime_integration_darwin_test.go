package sbx

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/wsl2"
)

// Report live progress without echoing command output, launch scripts or credentials.
type macGuestProgress struct{ t *testing.T }

func (p macGuestProgress) Write(b []byte) (int, error) {
	switch phase := strings.TrimSpace(string(b)); phase {
	case "正在准备 Ubuntu 24.04 虚拟机…", "正在启动 Ubuntu 虚拟机…",
		"Ubuntu · 检查虚拟机本机名", "Ubuntu · 已补充虚拟机本机名映射",
		"Ubuntu · 暂停登录", "Ubuntu · 启用管理连接计数", "Ubuntu · 清理管理连接计数",
		"Ubuntu · 核实管理通道", "Ubuntu · 核实 SSH 回包方向", "Ubuntu · 激活启动防火墙",
		"Ubuntu · 重建首次启动的管理连接", "Ubuntu · 检查预装组件", "Ubuntu · 安装启动防火墙",
		"Ubuntu · 准备工作账户", "Ubuntu · 初始化登录凭据":
		p.t.Log(phase)
	}
	return len(b), nil
}

// Only print names from this list. A guest diagnostic must never include
// arbitrary login output, the guest configuration, or any credential.
func macGuestStageReport(t *testing.T, parent context.Context, r *Runtime, sb *Sandbox) {
	ctx, stop := context.WithTimeout(parent, 24*time.Second)
	defer stop()
	before := time.Now()
	output, err := r.RootExecContext(ctx, sb, `set -eu
echo entered
systemctl is-active --quiet lee-sandbox-guestd.service && echo active
test -s /var/lib/lee-sandbox/guest-runtime/state.json && echo heartbeat
getent -s files hosts "$(hostname)" >/dev/null && echo localmap
timeout 2 getent ahostsv4 "$(hostname)" >/dev/null && echo resolved
timeout 3 sudo -n /usr/bin/true >/dev/null && echo sudo
nft list chain inet lee_sandbox output | grep -Fq 'policy drop' && echo filtered
echo finished`)
	t.Logf("Management command completed=%t in %s", err == nil, time.Since(before).Round(time.Millisecond))
	for _, stage := range []string{"entered", "active", "heartbeat", "localmap", "resolved", "sudo", "filtered", "finished"} {
		if strings.Contains("\n"+output+"\n", "\n"+stage+"\n") {
			t.Log("Guest confirmed", stage)
		}
	}
}

// Start with a clean environment. Only the guest's normal login hooks may
// supply authentication, and only a pinned host endpoint may receive it.
func macWorkspaceProbe(port int, body string) string {
	return fmt.Sprintf(`set -eu
runuser -u workspace -- env -i HOME=/workspace PATH=/usr/local/bin:/usr/bin:/bin /bin/bash -ls <<'LEE_LOGIN_PROBE'
set -eu
test -s /workspace/.claude/settings.json
test -r /etc/lee-sandbox/proxy.env
test -n "$LEE_PROXY_USERNAME"
test -n "$LEE_PROXY_PASSWORD"
endpoint=%s:%d
test "$LEE_PROXY_HOST:$LEE_PROXY_PORT" = "$endpoint"
case "$http_proxy" in http://*:*@"$endpoint") ;; *) exit 1 ;; esac
test "$http_proxy" = "$HTTP_PROXY"
test "$http_proxy" = "$https_proxy"
test "$http_proxy" = "$HTTPS_PROXY"
%s
LEE_LOGIN_PROBE
`, limaGateway, port, body)
}

// Run from the staged bundle so this exercises the packaged manager, its
// entitlements and template parser. Never use the runner's personal Lima home.
func TestMacLimaInstalledRuntime(t *testing.T) {
	if os.Getenv("LEE_TEST_MAC_GUEST") != "1" {
		t.Skip("requires staged application")
	}
	home, err := os.MkdirTemp("/private/tmp", "lv")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(home)
	t.Setenv("HOME", home)
	p := Paths{Local: filepath.Join(home, "local"), Roaming: filepath.Join(home, "roaming")}
	t.Setenv("LEE_SANDBOX_LOCAL", p.Local)
	t.Setenv("LEE_SANDBOX_ROAMING", p.Roaming)
	t.Setenv("LEE_SANDBOX_HOST_SSH", filepath.Join(home, "ssh"))
	if supported := os.Getenv("LEE_TEST_VZ") == "1"; supported != vzSupported() || supported != limaInstalled().Usable {
		t.Fatal("setup status does not match native VZVirtualMachine.isSupported")
	}
	s, err := OpenAt(p)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	sb := NewSandbox("mac-runtime")
	sb.Timezone = "UTC"
	sb.Locale = "en_US.UTF-8"
	sb.SetClaudeConfig(NewClaudeConfig())
	if err = s.Store.CreateSandbox(sb); err != nil {
		t.Fatal(err)
	}
	if err = s.ensureGuestProxyCredential(sb); err != nil {
		t.Fatal(err)
	}
	ports, err := p.EnsurePorts(sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	ro, rw := filepath.Join(home, "Read only"), filepath.Join(home, "Writable")
	for _, path := range []string{ro, rw} {
		if err = os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err = os.WriteFile(filepath.Join(ro, "source"), []byte("source"), 0600); err != nil {
		t.Fatal(err)
	}
	srv := &Server{backend: s, desktop: &desktopGate{}}
	var selected string
	srv.SetMountPicker(func() (string, error) { return selected, nil })
	defer srv.SetMountPicker(nil)
	action := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "/api/sandboxes/"+sb.ID+"/mounts", strings.NewReader(body))
		req.SetPathValue("id", sb.ID)
		rec := httptest.NewRecorder()
		srv.mountAction(rec, req)
		return rec
	}
	if rec := action(`{"action":"pick"}`); rec.Code != 200 || !strings.Contains(rec.Body.String(), "cancelled") {
		t.Fatal("picker cancellation", rec.Code)
	}
	selected = home
	if rec := action(`{"action":"pick"}`); rec.Code == 200 {
		t.Fatal("granted home")
	}
	items := []DirMount{{GuestPath: "/workspace/ro", ReadOnly: true}, {GuestPath: "/workspace/rw"}}
	for i, folder := range []string{ro, rw} {
		selected = folder
		rec := action(`{"action":"pick"}`)
		if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &items[i]) != nil || items[i].HostPath != folder || items[i].SourceID == "" {
			t.Fatal("picker did not bind folder", rec.Code)
		}
	}
	body, err := json.Marshal(map[string]any{"action": "save", "mounts": items})
	if err != nil {
		t.Fatal(err)
	}
	if rec := action(string(body)); rec.Code == 200 || len(s.loadMounts(sb.ID)) != 0 {
		t.Fatal("selection alone must not grant access")
	}
	asked := 0
	srv.SetDialogHandler(func(_ context.Context, d Dialog) (DialogResult, error) {
		asked++
		return DialogResult{Accepted: d.Kind == "confirm"}, nil
	})
	defer srv.SetDialogHandler(nil)
	for pass := 1; pass <= 2; pass++ {
		if rec := action(string(body)); rec.Code != 200 || asked != 2 {
			t.Fatalf("folder approval pass %d HTTP %d prompts %d", pass, rec.Code, asked)
		}
	}
	t.Log("Folder selection, confirmation, cancellation, grant reuse and access modes passed")
	mounts, err := limaMounts(s, sb)
	if err != nil || strings.Count(mounts, "\"location\"") != 2 || strings.Count(mounts, "\"writable\":true") != 1 {
		t.Fatal("incorrect shared directory permissions", err)
	}
	initial, explicit, err := desiredLimaResources(sb)
	if err != nil || explicit {
		t.Fatal("default allocation was unexpectedly explicit", err)
	}
	spec, err := limaTemplateFor(runtime.GOARCH, ports.SSH, mounts, initial)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(home, "qa.yaml")
	if err = os.WriteFile(path, []byte(spec), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 14*time.Minute)
	defer cancel()
	cmd, err := wsl2.LimaCommand(ctx, "validate", path)
	if err != nil {
		t.Fatal(err)
	}
	if out, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("limactl validate: %v: %.1000s", e, out)
	}
	if inventory, e := limaList(ctx); e != nil || len(inventory) != 0 {
		t.Fatal("unexpected Lima inventory", e)
	}
	t.Log("Packaged limactl validated the VZ template, private inventory and directory permissions")
	t.Run("IsolateDamagedRegistration", func(t *testing.T) {
		// Only fixture directories in this test's private Lima home. A
		// directory without lima.yaml is a real Broken registration.
		healthy, broken := NewSandbox("healthy"), NewSandbox("damaged")
		for _, box := range []*Sandbox{healthy, broken} {
			dir, err := limaDir(box)
			if err != nil || !strings.HasPrefix(dir, home+string(os.PathSeparator)) {
				t.Fatal("not an isolated inventory fixture", err)
			}
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			defer os.RemoveAll(dir)
			if box == healthy {
				if err := os.WriteFile(filepath.Join(dir, "lima.yaml"), []byte(spec), 0600); err != nil {
					t.Fatal(err)
				}
			}
		}
		if _, err := limaList(ctx); err == nil {
			t.Fatal("accepted an incomplete inventory during exit")
		}
		if _, err := limaTarget(ctx, broken); err == nil {
			t.Fatal("damaged VM treated as stopped")
		}
		if live, err := limaTarget(ctx, healthy); err != nil || len(live) != 1 || live[healthy.DistroName()] {
			t.Fatal("damaged registration blocked the healthy VM", err)
		}
		if err := verifyLimaVacant(ctx, healthy.DistroName()); err == nil {
			t.Fatal("existing guest reported vacant")
		}
		if err := verifyLimaVacant(ctx, sb.DistroName()); err != nil {
			t.Fatal("unrelated guest cannot be created", err)
		}
	})
	t.Run("LiveBoot", func(t *testing.T) {
		if os.Getenv("LEE_TEST_VZ") == "0" {
			t.Skip("VZVirtualMachine.isSupported is false on this runner")
		}
		if os.Getenv("LEE_TEST_VZ") != "1" {
			t.Fatal("missing VZ capability result")
		}
		l, e := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", ports.VMSocks))
		if e != nil {
			t.Fatal(e)
		}
		cfg := NewGuestConfig(sb, ports, limaGateway)
		auth := "Basic " + base64.StdEncoding.EncodeToString([]byte(cfg.ProxyUsername+":"+cfg.ProxyPassword))
		var accepted, anonymous, invalid atomic.Int32
		server := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// The readiness check also sends an anonymous CONNECT. Count
			// only explicit, absolute-form test requests from the login shell.
			probe := r.Method == "GET" && r.URL.String() == "http://lee.invalid/probe" && r.Host == "lee.invalid"
			if header := r.Header.Get("Proxy-Authorization"); header != auth {
				if probe {
					if header == "" {
						anonymous.Add(1)
					} else {
						invalid.Add(1)
					}
				}
				w.Header().Set("Proxy-Authenticate", "Basic realm=\"test\"")
				w.WriteHeader(407)
				return
			}
			if !probe {
				w.WriteHeader(403)
				return
			}
			accepted.Add(1)
			io.WriteString(w, "lee-guest-ok")
		})}
		go server.Serve(l)
		defer server.Close()
		r := s.Runtime()
		t.Log("Creating isolated Ubuntu instance with the staged VZ driver")
		createCtx, cancelCreate := context.WithTimeout(ctx, 6*time.Minute)
		defer cancelCreate()
		progress := macGuestProgress{t}
		if err := r.createLima(createCtx, sb, ports, progress); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := r.stopLima(sb); err != nil {
				t.Error(err)
				return
			}
			if err := r.removeLima(sb); err != nil {
				t.Error(err)
			}
		}()
		if current, err := r.installedLimaResources(sb); err != nil || current != initial {
			t.Fatal("initial VZ allocation mismatch", current, err)
		}
		// Redistribute resources between cold boots without introducing
		// a second VM. This runner has room for the default 2/4 allocation.
		resized := limaResources{CPUs: initial.CPUs, MemoryGiB: initial.MemoryGiB - 1}
		if resized.MemoryGiB < 2 {
			t.Fatal("insufficient memory for the two-boot resize check")
		}
		// startLima intentionally leaves the database status untouched. This
		// simulates a workbench crash before StatusRunning was persisted.
		saved, err := s.Store.Setting(mountsKey + sb.ID)
		if err != nil || saved == "" {
			t.Fatal("missing mapping record")
		}
		for i := 1; i <= 2; i++ {
			expected := initial
			if i == 2 {
				expected = resized
			}
			t.Logf("Starting VZ instance for boot %d", i)
			bootCtx, cancelBoot := context.WithTimeout(ctx, 7*time.Minute)
			defer cancelBoot()
			if err := r.startLima(bootCtx, sb, progress, &startAttempt{}, func(c context.Context, b *Sandbox) error {
				t.Log("Bootstrapped Ubuntu. Installing the guest service")
				if err := s.prepareSSHLogin(c, b); err != nil {
					return err
				}
				err := r.ensureGuestAgentContext(c, b)
				macGuestStageReport(t, c, r, b)
				if err == nil {
					t.Log("Guest service started")
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
			if cached, err := s.Store.GetSandbox(sb.ID); err != nil || cached.Status != StatusStopped {
				t.Fatal("test requires a stale stopped database row")
			}
			if current, err := r.installedLimaResources(sb); err != nil || current != expected {
				t.Fatal("installed VZ resource request mismatch", current, err)
			}
			// The guest kernel reserves part of the assigned RAM. Check its
			// report independently of the exact, byte-based host allocation.
			res, err := s.Resources(bootCtx, sb.ID)
			assignedMB := int64(expected.MemoryGiB) * 1024
			if err != nil || !res.ActualAvailable || res.ResourceScope != "lima_vm" || res.DiskTotalMB <= 0 || res.CPUs != expected.CPUs ||
				res.MemoryMB > assignedMB || res.MemoryMB < assignedMB*3/4 {
				t.Fatalf("guest allocation mismatch: scope=%q, CPUs=%d, RAM=%d MiB, disk=%d MiB, expected %d/%d, err=%v", res.ResourceScope, res.CPUs, res.MemoryMB, res.DiskTotalMB, expected.CPUs, assignedMB, err)
			}
			t.Logf("VZ boot %d: %d CPUs, %d GiB assigned, Ubuntu reports %d MiB and %d MiB workspace", i, res.CPUs, expected.MemoryGiB, res.MemoryMB, res.DiskTotalMB)
			if _, err := s.saveLimaResources(bootCtx, sb.ID, resized); err == nil {
				t.Fatal("live resize accepted from a stale stopped row")
			}
			if _, err := s.SetDirMounts(sb.ID, nil); err == nil {
				t.Fatal("accepted revocation while VZ was still sharing directories")
			}
			if current, err := s.Store.Setting(mountsKey + sb.ID); err != nil || current != saved {
				t.Fatal("refused edit changed the existing mappings")
			}
			if i == 1 {
				current, err := s.readMounts(sb.ID)
				if err != nil || len(current) != 2 || !current[0].ReadOnly {
					t.Fatal("missing read-only share")
				}
				if _, err := s.guestMount(bootCtx, sb, current[0], "remove"); err != nil {
					t.Fatal("unable to detach the temporary guest bind", err)
				}
				if mounted, err := s.guestMount(bootCtx, sb, current[0], "check"); err != nil || mounted {
					t.Fatal("detached bind still reported mounted", err)
				}
				if err := s.verifyLimaMounts(bootCtx, sb); err != nil {
					t.Fatal("unable to recover the detached guest bind", err)
				}
				t.Log("Refused live edit with stale state and restored a detached read-only bind")
			}
			hostKey, err := r.hostKeyContext(bootCtx, sb)
			if err != nil || strings.TrimSpace(hostKey) == "" {
				t.Fatal("no verified login service host key", err)
			}
			login, err := p.WriteSSHAccess(sb, ports.SSH, hostKey)
			if err != nil {
				t.Fatal(err)
			}
			if err := r.applyLocaleTimezoneContext(bootCtx, sb); err != nil {
				t.Fatal("applying guest locale", err)
			}
			t.Log("Installing Claude settings and the authenticated guest proxy profile")
			if err := r.InstallClaudeSettings(sb); err != nil {
				t.Fatal("installing guest Claude settings failed")
			}
			host, err := r.GuestHostAddressContext(bootCtx, sb)
			if err != nil || host != limaGateway {
				t.Fatal("guest host probe did not resolve the pinned Lima gateway")
			}
			proxy, err := s.guestProxySpecForHost(sb, s.kernel(sb), host)
			if err != nil || proxy.Port != ports.VMSocks || proxy.Username != cfg.ProxyUsername || proxy.Password != cfg.ProxyPassword || proxy.Username == "" || proxy.Password == "" {
				t.Fatal("guest proxy profile differs from the bound endpoint")
			}
			if err := s.installGuestProxyEnv(bootCtx, sb, proxy); err != nil {
				t.Fatal("installing guest proxy profile failed")
			}
			sshCtx, closeSSH := context.WithTimeout(ctx, 15*time.Second)
			loginTest := exec.CommandContext(sshCtx, "/usr/bin/ssh", "-F", login.Config, "-oBatchMode=yes", "-oStrictHostKeyChecking=yes",
				"-oIdentityAgent=none", "-oConnectTimeout=7", login.Alias, "id -un")
			loginTest.Env = []string{"HOME=" + home, "PATH=/usr/bin:/bin"}
			user, sshErr := loginTest.Output()
			closeSSH()
			if sshErr != nil || strings.TrimSpace(string(user)) != "workspace" {
				t.Fatal("SSH alias with pinned host key and managed workspace key failed", sshErr)
			}
			if e := s.verifyLimaResumption(bootCtx, sb, ports); e != nil {
				t.Fatal("ready VM did not pass independent recovery checks", e)
			}
			check := `set -eu
systemctl is-active --quiet lee-sandbox-guestd.service
systemctl is-active --quiet lee-login.service
test "$(stat -c '%U:%G:%a' /etc/lee-sandbox/proxy.env)" = root:workspace:640
runuser -u workspace -- bash -euc '
test "$(cat /workspace/ro/source)" = source
! touch /workspace/ro/denied 2>/dev/null || exit 1
printf "ready" >/workspace/rw/result
'
`
			if _, err := r.RootExecContext(bootCtx, sb, check); err != nil {
				t.Fatal("guest service, credential file permissions or directory assertion failed")
			}
			t.Log("Checking workspace proxy authentication, anonymous and wrong-password cases")
			loginProbe := macWorkspaceProbe(ports.VMSocks, `
url=http://lee.invalid/probe
test "$(curl -q -fsS --max-time 8 --noproxy '' "$url")" = lee-guest-ok
for denied in "http://$endpoint" "http://fixture:wrong@$endpoint"; do
  code=$(http_proxy="$denied" curl -q -s --max-time 8 --noproxy '' -o /dev/null -w '%{http_code}' "$url")
  test "$code" = 407
done`)
			if _, err := r.RootExecContext(bootCtx, sb, loginProbe); err != nil || accepted.Load() != int32(i) || anonymous.Load() != int32(i) || invalid.Load() != int32(i) {
				t.Fatalf("workspace proxy authentication failed at boot %d (accepted %d, anonymous %d, invalid %d)", i, accepted.Load(), anonymous.Load(), invalid.Load())
			}
			if data, err := os.ReadFile(filepath.Join(rw, "result")); err != nil || string(data) != "ready" {
				t.Fatal("missing write-through")
			}
			if err := os.Remove(filepath.Join(rw, "result")); err != nil {
				t.Fatal(err)
			}
			if i == 2 {
				t.Log("Disconnecting the private proxy and verifying fail-closed behaviour")
				// Use a second, already-bound local destination. DNS failure for
				// .invalid would not demonstrate that no direct request arrived.
				target, err := net.Listen("tcp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				var reached atomic.Bool
				canary := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.NotFoundHandler(), ConnState: func(_ net.Conn, state http.ConnState) {
					if state == http.StateNew {
						reached.Store(true)
					}
				}}
				go canary.Serve(target)
				defer canary.Close()
				if err := server.Close(); err != nil {
					t.Fatal(err)
				}
				if err := r.checkLimaNetwork(bootCtx, sb, ports); err == nil || bootCtx.Err() != nil {
					t.Fatal("the closed proxy should fail guest readiness")
				}
				// Depending on the usernet implementation, a disconnected
				// forward may be refused, time out or reset after the TCP SYN.
				offline := macWorkspaceProbe(ports.VMSocks, fmt.Sprintf(`
rc=0
curl -q -s --max-time 5 --noproxy '' -o /dev/null http://%s:%d/probe || rc=$?
case "$rc" in 7|28|52|56) ;; *) exit 1 ;; esac`, limaGateway, target.Addr().(*net.TCPAddr).Port))
				if _, err := r.RootExecContext(bootCtx, sb, "set -eu\nnft list chain inet lee_sandbox output | grep -q 'policy drop'\n"+offline); err != nil || reached.Load() {
					t.Fatal("guest must retain the firewall and fail to connect after proxy shutdown")
				}
			}
			cancelBoot()
			if err := r.stopLima(sb); err != nil {
				t.Fatal(err)
			}
			if err := r.checkLimaMountEdit(ctx, sb); err != nil {
				t.Fatal("verified stopped VM must allow mount edits", err)
			}
			if i == 1 {
				original := ro + ".original"
				if err := os.Rename(ro, original); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(ro, 0700); err != nil {
					t.Fatal(err)
				}
				if err := r.refreshLimaMounts(sb, false); err == nil {
					t.Fatal("accepted a replacement folder with the same path")
				}
				if err := os.Remove(ro); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(original, ro); err != nil {
					t.Fatal(err)
				}
				view, err := s.saveLimaResources(ctx, sb.ID, resized)
				if err != nil || !view.Editable || !view.Pending || view.limaResources != resized ||
					view.ActiveCPUs != initial.CPUs || view.ActiveMemoryGiB != initial.MemoryGiB {
					t.Fatal("stopped allocation change was not staged", view, err)
				}
				current, err := s.Store.GetSandbox(sb.ID)
				if err != nil {
					t.Fatal(err)
				}
				sb = current
				if err := r.refreshLimaMounts(sb, true); err == nil {
					t.Fatal("in-place resource change should require a cold boot")
				}
				if current, err := r.installedLimaResources(sb); err != nil || current != initial {
					t.Fatal("changing a setting rewrote the active VM before cold boot", current, err)
				}
			}
			t.Logf("boot %d, guestd, SSH, HTTP proxy and VirtioFS read/write permissions verified", i)
		}
	})
}
