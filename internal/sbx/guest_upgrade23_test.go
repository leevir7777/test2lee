package sbx

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGuestUpgrade23AgentSelection(t *testing.T) {
	p := Paths{Local: t.TempDir()}
	files := []string{
		p.GuestAgentPath(),
		filepath.Join(p.Local, "runtime-assets", "guestd-linux-amd64"),
		filepath.Join(p.Local, "custom"),
	}
	for _, file := range files {
		if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(filepath.Base(file)), 0600); err != nil {
			t.Fatal(err)
		}
	}
	bundle := bundledAssetIn(p.Local, "guestd-linux-amd64")
	for _, tc := range []struct{ name, override, bundle, want, source string }{
		{"installed-upgrade", "", bundle, files[1], "bundled"},
		{"source-only", "", "", files[0], "data"},
		{"explicit", files[2], bundle, files[2], "env"},
		{"missing-override", files[2] + ".missing", bundle, "", ""},
		{"directory-override", p.Local, bundle, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("LEE_SANDBOX_GUESTD", tc.override)
			path, source, ok := selectGuestAgent(p, tc.bundle)
			if path != tc.want || source != tc.source || ok != (tc.want != "") {
				t.Fatalf("unexpected guestd selection (source=%s, found=%v)", source, ok)
			}
		})
	}
}

func TestGuestUpgrade23KernelReuse(t *testing.T) {
	for _, kernel := range []string{KernelClash, KernelSingbox} {
		t.Run(kernel, func(t *testing.T) {
			dir := t.TempDir()
			sb := &Sandbox{RootPassword: "legacy-fixture"}
			p := Ports{VMSocks: 21001, BrowserSocks: 21002, ClashAPI: 21003}
			file := "host-clash.yaml"
			if kernel == KernelSingbox {
				file = "host-singbox.json"
			}
			save := func(data []byte) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(dir, file), data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			render := func() {
				user, password := vmSocksCredential(sb)
				if kernel == KernelSingbox {
					save(renderSingboxConfig(p, nil, user, password, "fixture", dir, nil))
				} else {
					save(renderClashConfig(p, nil, nil, user, password, "fixture", nil, nil))
				}
			}
			check := func(want string) {
				t.Helper()
				if got := guestBindingStatus(dir, kernel, p.VMSocks, sb, guestBindAddresses()); got != want {
					t.Fatalf("binding status %s, want %s", got, want)
				}
				if guestBindingsCurrent(dir, kernel, p.VMSocks, sb) != (want == ProbeOK) {
					t.Fatal("reuse decision did not match binding status")
				}
			}
			check(ProbeUnknown)
			save([]byte("   "))
			check(ProbeUnknown)
			save([]byte("{bad: ["))
			check(ProbeUnknown)
			render()
			check(ProbeOK)
			sb.GuestProxyPassword = "independent-fixture"
			check(ProbeFail)
			render()
			check(ProbeOK)
			sb.GuestProxyPassword = "rotated-fixture"
			check(ProbeFail)
		})
	}
}

func TestGuestUpgrade23EveryListener(t *testing.T) {
	const port = 21001
	hosts := []string{"127.0.0.1", "172.18.0.1"}
	sb := &Sandbox{GuestProxyPassword: "current-fixture"}
	for _, kernel := range []string{KernelClash, KernelSingbox} {
		t.Run(kernel, func(t *testing.T) {
			dir := t.TempDir()
			name, group, key := "host-clash.yaml", "listeners", "port"
			if kernel == KernelSingbox {
				name, group, key = "host-singbox.json", "inbounds", "listen_port"
			}
			for _, test := range []string{"valid", "extra-user", "stale", "wrong-user", "removed", "duplicate", "public", "wrong-port", "wrong-type"} {
				t.Run(test, func(t *testing.T) {
					listener := func(host string) map[string]any {
						return map[string]any{"type": "mixed", "listen": host, key: port, "users": []map[string]string{{"username": "sbx", "password": sb.GuestProxyPassword}}}
					}
					second := listener(hosts[1])
					users := second["users"].([]map[string]string)
					switch test {
					case "extra-user":
						second["users"] = append(users, users[0])
					case "stale":
						users[0]["password"] = "previous-fixture"
					case "wrong-user":
						users[0]["username"] = "another"
					case "removed":
						delete(second, "users")
					case "duplicate":
						second["listen"] = hosts[0]
					case "public":
						second["listen"] = "0.0.0.0"
					case "wrong-port":
						second[key] = port + 1
					case "wrong-type":
						second["type"] = "socks"
					}
					data, err := json.Marshal(map[string]any{group: []any{listener(hosts[0]), second}})
					if err != nil || os.WriteFile(filepath.Join(dir, name), data, 0600) != nil {
						t.Fatal("could not build synthetic listener file")
					}
					want := ProbeFail
					if test == "valid" {
						want = ProbeOK
					}
					if got := guestBindingStatus(dir, kernel, port, sb, hosts); got != want {
						t.Fatalf("binding status %s, want %s", got, want)
					}
				})
			}
		})
	}
}

func TestGuestUpgrade23ConfigMismatch(t *testing.T) {
	sb := &Sandbox{ID: "sbx_current0001", GuestProxyPassword: "current-fixture"}
	cfg := NewGuestConfig(sb, Ports{VMSocks: 21001}, "127.0.0.1")
	r := &Runtime{}
	var malformed bool
	r.rootExecFn = func(_ *Sandbox, _ string) (string, error) {
		if malformed {
			return "bad-json-fixture", nil
		}
		data, err := cfg.JSON()
		return string(data), err
	}
	if _, err := r.readGuestConfig(sb); err != nil {
		t.Fatal("current guest credentials rejected")
	}
	cfg.ProxyPassword = "old-fixture"
	for _, broken := range []bool{false, true} {
		malformed = broken
		_, err := r.readGuestConfig(sb)
		if err == nil || errors.Is(err, errGuestConfigMismatch) == malformed || strings.Contains(err.Error(), "fixture") {
			t.Fatal("wrong mismatch classification or unredacted diagnostic")
		}
	}
}
