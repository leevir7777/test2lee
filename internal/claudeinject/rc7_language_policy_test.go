package claudeinject

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// R7-P2-03: the Desktop language guard must agree with the Go profile.
// Under the default "sandbox" policy a zh-CN locale change is allowed; the hard
// anti-Chinese block exists only when an explicit en-only policy is selected.
// The JS asset is exercised with real Node (v22+); static markers cover the
// case where Node is unavailable.
func TestRC7LanguagePolicyAllowsSandboxLocale(t *testing.T) {
	node := lookNode(t)
	asset, err := filepath.Abs(filepath.Join("assets", "desktop-permissions.cjs"))
	if err != nil {
		t.Fatal(err)
	}

	out, err := runNodeHarness(t, node, asset, "sandbox")
	if err != nil {
		t.Fatalf("node harness failed: %v\n%s", err, out)
	}
	var res struct {
		Threw       bool     `json:"threw"`
		Calls       []string `json:"calls"`
		GuardSource string   `json:"guardSource"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("parse node output %q: %v", out, err)
	}
	if res.Threw {
		t.Fatal("sandbox policy must not block a zh-CN locale change")
	}
	if len(res.Calls) != 1 || res.Calls[0] != "zh-CN" {
		t.Fatalf("underlying locale listener was not called with zh-CN: %#v", res.Calls)
	}
	if strings.Contains(res.GuardSource, "不要改成中文") {
		t.Fatal("sandbox policy must not install the hard anti-Chinese DOM guard")
	}

	// Explicit en-only policy keeps the historical block.
	out, err = runNodeHarness(t, node, asset, "en-only")
	if err != nil {
		t.Fatalf("node harness en-only failed: %v\n%s", err, out)
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("parse en-only output %q: %v", out, err)
	}
	if !res.Threw {
		t.Fatal("explicit en-only policy must still reject zh-CN locale changes")
	}
	if !strings.Contains(res.GuardSource, "不要改成中文") {
		t.Fatal("en-only policy must install the anti-Chinese DOM guard")
	}
}

func TestRC7NetworkDecisionFailClosed(t *testing.T) {
	node := lookNode(t)
	asset, err := filepath.Abs(filepath.Join("assets", "desktop-permissions.cjs"))
	if err != nil {
		t.Fatal(err)
	}
	script := `
const dp = require(process.argv[1]);
const cases = [
  ["https://example.com/ws", {}],
  ["wss://example.com/ws", {}],
  ["http://127.0.0.1:7890", {}],
  ["ws://localhost:7890", {}],
  ["wss://example.com/ws", {routed:true}],
];
console.log(JSON.stringify(cases.map(([u,o]) => dp.rc7NetworkDecision(u,o))));
`
	out, err := runNodeScript(t, node, asset, script)
	if err != nil {
		t.Fatalf("node network decision failed: %v\n%s", err, out)
	}
	var decisions []struct {
		Blocked bool   `json:"blocked"`
		Reason  string `json:"reason"`
	}
	if err := json.Unmarshal([]byte(out), &decisions); err != nil {
		t.Fatalf("parse %q: %v", out, err)
	}
	if len(decisions) != 5 {
		t.Fatalf("want 5 decisions, got %d", len(decisions))
	}
	if !decisions[0].Blocked || !decisions[1].Blocked {
		t.Fatal("external https/wss without routed SOCKS must be blocked")
	}
	if decisions[2].Blocked || decisions[3].Blocked {
		t.Fatal("loopback proxy/local endpoints must be allowed")
	}
	if decisions[4].Blocked {
		t.Fatal("an explicitly SOCKS-routed external connection must be allowed")
	}
}

// Static coverage for the bootstrap wiring: WebSocket/undici fail-closed patch
// and policy-driven guard installation must be present even without Node.
func TestRC7BootstrapNetworkAndLanguageMarkers(t *testing.T) {
	src := readAsset(t, "bootstrap.cjs")
	for _, marker := range []string{
		"RC7_WS_FAIL_CLOSED",
		"rc7NetworkDecision",
		"LEE_CLAUDE_LANGUAGE_GUARD",
		"languageGuardSource",
	} {
		if !strings.Contains(src, marker) {
			t.Errorf("bootstrap.cjs missing RC7 marker %q", marker)
		}
	}
	perm := readAsset(t, "desktop-permissions.cjs")
	if !strings.Contains(perm, "rc7NetworkDecision") {
		t.Error("desktop-permissions.cjs must export rc7NetworkDecision")
	}
	if !strings.Contains(perm, "resolveLanguagePolicy") {
		t.Error("desktop-permissions.cjs must expose resolveLanguagePolicy")
	}
}

func lookNode(t *testing.T) string {
	t.Helper()
	p, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not available; static assertions still run")
	}
	return p
}

func runNodeHarness(t *testing.T, node, asset, policy string) (string, error) {
	t.Helper()
	script := `
const dp = require(process.argv[1]);
let calls = [];
const listener = (event, locale) => { calls.push(locale); return 'ok'; };
const handler = dp.wrapHandler('x$_$_DesktopIntl_$_requestLocaleChange', listener, {languagePolicy: process.argv[2]});
let threw = false;
try { handler({}, 'zh-CN'); } catch (e) { threw = true; }
console.log(JSON.stringify({threw, calls, guardSource: dp.languageGuardSource(process.argv[2])}));
`
	return runNodeScript(t, node, asset, script, policy)
}

func runNodeScript(t *testing.T, node, asset, script string, extra ...string) (string, error) {
	t.Helper()
	args := append([]string{"-e", script, asset}, extra...)
	cmd := exec.Command(node, args...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func readAsset(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("assets", name))
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return string(b)
}
