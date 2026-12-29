package sbx

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/sbxguest"
)

func TestClaudeGuest63InteractiveRefresh(t *testing.T) {
	sb := NewSandbox("terminal")
	sb.GuestProxyPassword = "test-secret"
	for _, mode := range []string{"current", "old-host", "old-port", "changed-route", "replaced", "unready", "wrong-password", "write-error"} {
		t.Run(mode, func(t *testing.T) {
			cfg := NewGuestConfig(sb, Ports{VMSocks: 32123}, "172.20.0.1")
			spec := NewGuestProxySpec(KernelClash, cfg.ProxyHost, cfg.ProxyPort, cfg.ProxyUsername, cfg.ProxyPassword)
			switch mode {
			case "old-host":
				cfg.ProxyHost = "172.20.0.2"
			case "old-port":
				cfg.ProxyPort++
			case "wrong-password":
				cfg.ProxyPassword = "unrelated"
			}
			data, _ := json.Marshal(cfg)
			cfg.SourceID = "1:23"
			st := sbxguest.NewState(cfg, "fixture", 101)
			if mode == "replaced" {
				st.ConfigSourceID = "2:34"
			}
			if mode == "unready" {
				st.Firewall = sbxguest.FirewallUnsynced
			}
			writes := 0
			r := &Runtime{guestContextFn: func(_ context.Context, _ *Sandbox, user, script string) (string, error) {
				if user != "root" {
					t.Fatal("unexpected caller")
				}
				switch {
				case strings.Contains(script, "source_id=$(stat"):
					return "source=1:23\n" + string(data), nil
				case strings.Contains(script, "systemctl is-active"):
					return "fixture\n101\n" + string(sbxguest.RenderState(st)), nil
				case strings.Contains(script, "LEE_SANDBOX_PROXY_ENV_EOF"):
					writes++
					for _, part := range []string{"test ! -L /etc/lee-sandbox", "stat -Lc '%d:%i'", "chown root:workspace", "chmod 0640", "mv -fT", spec.HTTPURL} {
						if !strings.Contains(script, part) {
							t.Fatal("incomplete atomic credential update")
						}
					}
					for _, bad := range []string{"curl ", "systemctl", "apt.conf", "npmrc", "/etc/environment", "api.anthropic.com"} {
						if strings.Contains(script, bad) {
							t.Fatal("unexpected guest side effect")
						}
					}
					if mode == "write-error" {
						return "test-secret", ErrInvalid
					}
					return "", nil
				}
				t.Fatal("unexpected operation")
				return "", ErrInvalid
			}}
			ok := r.refreshTerminalEnv(t.Context(), sb, spec, func() bool { return mode != "changed-route" })
			if ok != (mode == "current") || (writes == 1) != (mode == "current" || mode == "write-error") {
				t.Fatal("unsafe or missing write", writes)
			}
		})
	}
}

func TestClaudeGuest63Failure(t *testing.T) {
	for _, tc := range []struct{ raw, state, class string }{
		{probe23Controls + "000 000 0.000000 0.000000 0.000000 13.002686 RC=28 ERR=private", "guest_proxy_unreachable", ErrClassTimeout},
		{"@@NOAUTH@@\n@@LOCAL_TCP@@\n000 CONNECT=000 RC=28 ERR=private", "guest_proxy_unreachable", ErrClassTimeout},
		{"@@NOAUTH@@\n@@LOCAL_TCP@@\n000 CONNECT=000 RC=7 ERR=private", "guest_proxy_unreachable", ErrClassProxyAbsent},
		{"@@LOCAL_CONTROL@@\n000 CONNECT=000 RC=28 ERR=private", "guest_proxy_unverified", ErrClassUnavailable},
	} {
		p := parseClaudePreflight(tc.raw)
		b, _ := json.Marshal(p)
		if p.State != tc.state || p.ErrorClass != tc.class || p.ProxyAuthOK || p.APIHTTPStatus != 0 || strings.Contains(string(b), "private") || strings.Contains(p.summary(), "节点") {
			t.Fatal("misclassified or unsanitized failure", p.State, p.ErrorClass)
		}
	}
}

func TestClaudeGuest63Drift(t *testing.T) {
	s, sb, _, _ := gateway24Fixture(t, func() (string, error) { return "mode=nat\ngateway=172.20.0.1\n", nil })
	sb.Status = StatusRunning
	spec, err := s.guestProxySpecForHost(sb, s.kernel(sb), "172.20.0.2")
	if err != nil {
		t.Fatal(err)
	}
	for _, queryIP := range []bool{true, false} {
		p := s.checkClaudeRoutePinned(t.Context(), sb, queryIP, &claudeGuestPin{spec: spec})
		if p.State != "guest_proxy_unverified" || p.ProxyAuthOK || strings.Contains(p.Detail, "172.20.") {
			t.Fatal("changed gateway must veto credentials", p.State)
		}
	}
}

// Opt-in native test shell. No WSL, user startup files, network or real proxy.
func TestClaudeGuest63Shell(t *testing.T) {
	bash := os.Getenv("LEE_TEST_PROMPT_BASH")
	if bash == "" {
		t.Skip("supply isolated Bash")
	}
	run := func(text string) string {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, bash, "--noprofile", "--norc", "-s")
		cmd.Dir = t.TempDir()
		cmd.Env = []string{"HOME=.", "PATH=/usr/bin:/bin", "LC_ALL=C"}
		cmd.Stdin = strings.NewReader(text)
		b, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatal("isolated fixture failed", err)
		}
		return string(b)
	}
	fixture := `set -u
probe() {
  printf '%s\n' "$1" | /bin/bash --noprofile --norc -s
  rc=$?
  printf ' RC=%s ERR=\n' "$rc"
}
curl(){
  read -r setting
  case "$setting" in 'proxy = "http://'*':1234"') ;; *) exit 99;; esac
  echo hit >>calls
  if [ "$(wc -l <calls)" -le "$FAILS" ]; then
    printf '000 CONNECT=000 0.000000'
    return 28
  fi
  case "$setting" in *wrong*) printf '000 CONNECT=403 0.001000';; *) printf '000 CONNECT=407 0.001000';; esac
  return 56
}
export -f curl
`
	controls := claudeLaunchControls("http://127.0.0.1:1234", "http://wrong@127.0.0.1:1234", "https://example.invalid")
	if strings.Count(controls, "curl -q --config - --noproxy") != 2 || strings.Contains(controls, "--insecure") {
		t.Fatal("curl can bypass proxy configuration")
	}
	controls = strings.TrimPrefix(controls, guestProbePrelude)
	for _, code := range []string{"407", "403"} {
		opened := strings.ReplaceAll(fixture, "CONNECT="+code, "CONNECT=200")
		out := run("export FAILS=0\n" + opened + controls + "\necho '@@AUTH@@'\n")
		if p := parseClaudePreflight(out); p.State != "guest_proxy_unverified" || strings.Contains(out, "@@AUTH@@") {
			t.Fatal("unexpected proxy acceptance did not stop credential use", out)
		}
	}
	for _, fails := range []string{"0", "1", "3"} {
		out := run("export FAILS=" + fails + "\n" + fixture + controls + "\necho '@@AUTH@@'\necho '401 200 0.000123 0.004123 0.010123 0.010200 RC=0 ERR='\n")
		p := parseClaudePreflight(out)
		if fails == "3" {
			if p.State != "guest_proxy_unreachable" || strings.Contains(out, "@@WRONG@@") || strings.Contains(out, "@@AUTH@@") {
				t.Fatal("persistent TCP failure did not stop", out)
			}
		} else if !p.ProxyAuthOK || !p.ProxyAuthRequired || p.State != "proxy_ok" {
			t.Fatal("failed recovery", out)
		}
	}
	prompt := strings.ReplaceAll(terminalPromptScript(NewSandbox("test")), guestProxyEnvFile, "./proxy.env")
	prompt = strings.ReplaceAll(prompt, `"$EUID" != 0`, `1 != 0`)
	out := run("export LEE_LOCAL_TERMINAL=1\necho 'export https_proxy=managed' > proxy.env\n" + prompt + `
https_proxy=stale
__lee_prompt
echo "$https_proxy"
https_proxy=manual
__lee_prompt
echo "$https_proxy"
`)
	if strings.TrimSpace(out) != "managed\nmanual" {
		t.Fatal("first prompt did not restore managed proxy exactly once", out)
	}
	out = run("export LEE_LOCAL_TERMINAL=classic LEE_PROXY_UNVERIFIED=1 https_proxy=stale LEE_PROXY_PASSWORD=test-secret\n" + prompt + "\n__lee_prompt\necho \"$https_proxy ${LEE_PROXY_PASSWORD:-empty}\"\n")
	if !strings.Contains(out, "127.0.0.1:0 empty") || strings.Contains(out, "test-secret") || !strings.Contains(out, "未能核实沙箱代理") {
		t.Fatal("unsafe repair shell")
	}
	// Simulate a non-login WSL shell where the bundled tool was missing
	// from PATH. A physical default route must not be queried in mirror mode.
	mode := strings.ReplaceAll(guestNetworkProbe, "/usr/lib/wsl/lib", "./bundled")
	out = run("mkdir bundled\nprintf '#!/bin/bash\\necho Mirrored\\n' > bundled/wslinfo\nchmod +x bundled/wslinfo\nip(){ exit 1; }\n" + mode)
	if strings.TrimSpace(out) != "mode=mirrored\ngateway=" {
		t.Fatal("missed bundled WSL mirror detection")
	}
	command := strings.ReplaceAll(claudeLoginExec, guestProxyEnvFile, "./proxy.env") + "/bin/bash -c 'echo \"$https_proxy\"'"
	if strings.TrimSpace(run("export https_proxy=stale\necho 'export https_proxy=managed' >proxy.env\n"+command)) != "managed" {
		t.Fatal("dedicated terminal inherited stale shell proxy")
	}
}
