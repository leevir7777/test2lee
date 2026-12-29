package sbx

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestLimaConfigurationAndShares(t *testing.T) {
	for _, a := range []string{"arm64", "amd64"} {
		doc, e := limaTemplate(a, 29411, "mounts: []\n")
		if e != nil {
			t.Fatal(e)
		}
		for _, part := range []string{"vmType: vz", "mountType: virtiofs", "mounts: []", "-" + a + ".img", "digest: \"sha256:", "loadDotSSHPubKeys: false", "forwardAgent: false", "propagateProxyEnv: false", "hostIP: \"127.0.0.1\"", "ignore: true"} {
			if !strings.Contains(doc, part) {
				t.Fatal(part, doc)
			}
		}
		if strings.Contains(doc, "~") || strings.Contains(doc, ".ssh/") {
			t.Fatal("implicit share")
		}
		grant := `mounts: [{"location":"/Users/test/安全 项目","mountPoint":"/mnt/lee/1122","writable":false}]`
		updated, e := changeLimaMounts([]byte(doc), grant)
		if e != nil {
			t.Fatal(e)
		}
		var result map[string]any
		if e = yaml.Unmarshal(updated, &result); e != nil || len(result["mounts"].([]any)) != 1 || result["mounts"].([]any)[0].(map[string]any)["writable"] != false {
			t.Fatal(e)
		}
		revoked, e := changeLimaMounts(updated, "mounts: []\n")
		if e != nil || strings.Contains(string(revoked), "/Users/") || !strings.Contains(string(revoked), "digest:") {
			t.Fatal(e, string(revoked))
		}
	}
	if _, e := limaTemplate("amd64", 23000, "mounts: []\nssh: {}"); e == nil {
		t.Fatal("template injection")
	}
	if _, e := limaTemplate("amd64", 22, "mounts: []"); e == nil {
		t.Fatal("invalid host port")
	}
}
func limaInventory(data []byte, home string) (map[string]bool, error) {
	states, err := parseLimaObservations(data, home)
	if err != nil {
		return nil, err
	}
	return states.checked("")
}

func TestLimaInventoryIsolatesDamagedPeer(t *testing.T) {
	home := t.TempDir()
	const a, b = "lee-sandbox-sbx-0123456789abcdef", "lee-sandbox-sbx-0123456789abcdee"
	record := func(name, status string) string {
		return fmt.Sprintf(`{"name":%q,"dir":%q,"vmType":"vz","status":%q}`, name, filepath.Join(home, name), status)
	}
	good := record(b, "Running")
	for _, bad := range []string{record(a, "Broken"), record(a, "Unknown"), strings.Replace(record(a, "Stopped"), "vz", "qemu", 1),
		record(a, "Running") + "\n" + record(a, "Stopped"), fmt.Sprintf(`{"name":%q,"dir":%q,"vmType":"vz","status":"Stopped"}`, a, home)} {
		states, err := parseLimaObservations([]byte(bad+"\n"+good), home)
		if err != nil || states[a].err == nil || states[b].err != nil || !states[b].running {
			t.Fatal("damaged peer must remain unknown without hiding healthy VM", states, err)
		}
		if _, err := states.checked(""); err == nil {
			t.Fatal("incomplete inventory accepted for whole-workbench exit")
		}
	}
	for _, raw := range []string{"", record(a, "Stopped"), good + "\n" + record(a, "Running"), record(b, "Broken")} {
		states, err := parseLimaObservations([]byte(raw), home)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = states.checked(b); err == nil {
			t.Fatal("mismatched target observation accepted")
		}
	}
	states, err := parseLimaObservations([]byte(record(b, "Stopped")), home)
	if err != nil {
		t.Fatal(err)
	}
	if valid, e := states.checked(b); e != nil || len(valid) != 1 || valid[b] {
		t.Fatal("stopped VM unavailable", valid, e)
	}
	if _, e := parseLimaObservations([]byte(good+"\n{"), home); e == nil {
		t.Fatal("truncated inventory treated as complete")
	}
}

func TestLimaInventoryAndPorts(t *testing.T) {
	name := "lee-sandbox-sbx-0123456789abcdef"
	home := t.TempDir()
	good := fmt.Sprintf(`{"name":%q,"dir":%q,"vmType":"vz","status":"Running"}`, name, filepath.Join(home, name))
	got, e := limaInventory([]byte(good), home)
	if e != nil || !got[name] {
		t.Fatal(got, e)
	}
	for _, bad := range []string{"{", good + "\n" + good, strings.Replace(good, "Running", "Unknown", 1), strings.Replace(good, "vz", "qemu", 1)} {
		if _, e = limaInventory([]byte(bad), home); e == nil {
			t.Fatal("accepted invalid inventory", bad)
		}
	}
	for raw, want := range map[string]int{"p1732\nf9\nn127.0.0.1:31770\n": 1732, "p1732\nn*:31770": 0, "p1732\nn127.0.0.1:31771": 0, "n127.0.0.1:31770": 0, "p177\nn127.0.0.1:31770\np233\nn127.0.0.1:31770": 0} {
		if parseDarwinListener([]byte(raw), 31770) != want {
			t.Fatalf("wrong listener: %q", raw)
		}
	}
}
func TestLimaTerminalAndSSH(t *testing.T) {
	cmd := filepath.Join(t.TempDir(), "Lee Sandbox", "limactl")
	s, e := limaTerminalScript(cmd, []string{"shell", "$HOME", "a'b"}, []string{"HOME=/Users/demo"})
	if e != nil || !strings.Contains(s, "'$HOME'") || !strings.Contains(s, "exec /usr/bin/env -i") {
		t.Fatal(e, s)
	}
	if _, e = limaTerminalScript(cmd, []string{"a\nb"}, nil); e == nil {
		t.Fatal("accepted newline")
	}
	sb := NewSandbox("本机测试")
	doc := renderLimaLogin(sb, 45123, "ssh-ed25519 AA", "")
	for _, want := range []string{"ExecStop=/bin/bash /etc/ssh/lee-login-stop 45123 stop", "ExecStopPost=/bin/bash /etc/ssh/lee-login-stop 45123 verify", "state established src 127.0.0.1", "dst 127.0.0.1", "MAINPID", "/proc/$pid/exe", "pid=", "test -z \"$left\""} {
		if !strings.Contains(doc, want) {
			t.Fatal("missing scoped SSH disconnect guard", want)
		}
	}
	for _, want := range []string{"PermitRootLogin no", "ListenAddress 127.0.0.1", "Port 45123", "AllowUsers workspace", "systemctl restart lee-login.service"} {
		if !strings.Contains(doc, want) {
			t.Fatal(want)
		}
	}
	if strings.Contains(doc, "ssh.service") || strings.Contains(doc, "ssh.socket") || strings.Contains(doc, "/etc/ssh/sshd_config") || strings.Contains(doc, "%!") {
		t.Fatal("changed management ssh or format error")
	}
}
