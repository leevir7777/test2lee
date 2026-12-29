package sbx

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/wsl2"
)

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
	if _, err = s.SetDirMounts(sb.ID, []DirMount{{HostPath: ro, GuestPath: "/workspace/ro", ReadOnly: true}, {HostPath: rw, GuestPath: "/workspace/rw"}}); err != nil {
		t.Fatal(err)
	}
	mounts, err := limaMounts(s, sb)
	if err != nil || strings.Count(mounts, "\"location\"") != 2 || strings.Count(mounts, "\"writable\":true") != 1 {
		t.Fatal("incorrect shared directory permissions", err)
	}
	spec, err := limaTemplate(runtime.GOARCH, ports.SSH, mounts)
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
		server := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Proxy-Authorization") != auth {
				w.Header().Set("Proxy-Authenticate", "Basic realm=\"test\"")
				w.WriteHeader(407)
				return
			}
			if r.Method != "GET" || r.Host != "lee.invalid" || r.URL.Path != "/probe" {
				w.WriteHeader(403)
				return
			}
			io.WriteString(w, "lee-guest-ok")
		})}
		go server.Serve(l)
		defer server.Close()
		r := s.Runtime()
		t.Log("Creating isolated Ubuntu instance with the staged VZ driver")
		createCtx, cancelCreate := context.WithTimeout(ctx, 6*time.Minute)
		defer cancelCreate()
		if err := r.createLima(createCtx, sb, ports, io.Discard); err != nil {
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
		for i := 1; i <= 2; i++ {
			t.Logf("Starting VZ instance for boot %d", i)
			bootCtx, cancelBoot := context.WithTimeout(ctx, 7*time.Minute)
			defer cancelBoot()
			if err := r.startLima(bootCtx, sb, io.Discard, &startAttempt{}, func(c context.Context, b *Sandbox) error {
				t.Log("Bootstrapped Ubuntu. Installing the guest service")
				if err := s.prepareSSHLogin(c, b); err != nil {
					return err
				}
				err := r.ensureGuestAgentContext(c, b)
				if err == nil {
					t.Log("Guest service started")
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
			hostKey, err := r.HostKey(sb)
			if err != nil || strings.TrimSpace(hostKey) == "" {
				t.Fatal("no verified login service host key", err)
			}
			login, err := p.WriteSSHAccess(sb, ports.SSH, hostKey)
			if err != nil {
				t.Fatal(err)
			}
			if err := r.ApplyLocaleTimezone(sb); err != nil {
				t.Fatal("applying guest locale", err)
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
			check := `set -eu
systemctl is-active --quiet lee-sandbox-guestd.service lee-login.service
runuser -u workspace -- bash -euc '
test "$(cat /workspace/ro/source)" = source
! touch /workspace/ro/denied 2>/dev/null || exit 1
printf "ready" >/workspace/rw/result
'
` + "test \"$(runuser -u workspace -- curl -q -fsS --max-time 8 --noproxy '' --proxy " + shQuote(fmt.Sprintf("http://%s:%d", limaGateway, ports.VMSocks)) + " --proxy-user " + shQuote(cfg.ProxyUsername+":"+cfg.ProxyPassword) + " http://lee.invalid/probe)\" = lee-guest-ok\n"
			if _, err := r.RootExecContext(ctx, sb, check); err != nil {
				t.Fatal("guest service, directory or proxy assertion failed")
			}
			if data, err := os.ReadFile(filepath.Join(rw, "result")); err != nil || string(data) != "ready" {
				t.Fatal("missing write-through")
			}
			if err := os.Remove(filepath.Join(rw, "result")); err != nil {
				t.Fatal(err)
			}
			if err := r.stopLima(sb); err != nil {
				t.Fatal(err)
			}
			t.Logf("boot %d, guestd, SSH, HTTP proxy and VirtioFS read/write permissions verified", i)
		}
	})
}
