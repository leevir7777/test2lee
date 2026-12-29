package sbx

import (
	"encoding/json"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestXrayEvents37(t *testing.T) {
	const connect = "proxy/socks: TCP Connect request to tcp:example.invalid:443"
	const dial = "transport/internet/tcp: dialing TCP to tcp:example.invalid:443"
	const forward = "proxy/vless/outbound: tunneling request to tcp:example.invalid:443"
	line := func(id, event string) string { return "10:00:00 [Info] [" + id + "] " + event + "\r\n" }
	raw := line("unknown", connect) + line("unknown", dial) + line("0", connect) + line("0", dial) +
		line("3", dial) + line("3", forward) + line("1", connect) + line("2", connect) + line("1", dial) + line("2", dial) +
		line("1", dial) + line("1", forward) + line("1", forward) + line("1", dial) +
		strings.Repeat("x", 5000) + line("2", forward)
	for _, size := range []int{1, 7, 64, 8192} {
		w := &xrayProbeEvents{start: time.Now().Add(-2 * time.Second)}
		for rest := raw; len(rest) > 0; {
			k := min(size, len(rest))
			n, e := w.Write([]byte(rest[:k]))
			if e != nil || n != k {
				t.Fatal("write incomplete")
			}
			rest = rest[k:]
		}
		d := &NodeDiagnostics{}
		w.annotate(d)
		w.annotate(d)
		if d.CoreDials != 3 || d.CoreRedials != 1 || d.CoreForwards != 1 || d.FirstForwardMS < 2000 || d.TLSVerified || d.HTTPStatus != 0 || d.NodeTCP {
			t.Fatalf("incorrect event attribution (%d) %+v", size, d)
		}
		data, _ := json.Marshal(d)
		if strings.Contains(string(data), "example") || w.warnings.String() != "" {
			t.Fatal("info line escaped collector")
		}
		_, _ = w.Write([]byte("10:00 [Warning] failed to open socket\n"))
		if !strings.Contains(w.warnings.String(), "failed to open socket") {
			t.Fatal("lost lifecycle error")
		}
	}
}

func TestXrayEventsUI37(t *testing.T) {
	for _, lang := range []string{"zh-CN", "en-US"} {
		js, err := workspaceAsset("app.js", lang)
		if err != nil {
			t.Fatal(err)
		}
		_, frag, ok := strings.Cut(string(js), "function exitProbeDetail(")
		if !ok {
			t.Fatal("exit details not found")
		}
		fn, _, ok := strings.Cut(frag, "const activeExitChecks")
		if !ok {
			t.Fatal("exit details boundary not found")
		}
		c := exec.Command("node", "-")
		langFlag := "false"
		if lang == "en-US" {
			langFlag = "true"
		}
		c.Stdin = strings.NewReader("const english=" + langFlag + ";function exitProbeDetail(" + fn + `
let diagnostics={node_tcp_observed:true,tls_started:true,core_dials:6,core_redials:3};
diagnostics.first_node_tcp_ms=563; diagnostics.first_redial_ms=16223;
let p={duration_ms:26000,attempts:3,diagnostics};
let a=exitProbeDetail(p);
if(!a.includes('0.6')||!a.includes('16.2')||!/首次重拨|First redial/.test(a))throw Error("timing missing " + a);
if (english && /[\u4e00-\u9fff]/.test(a)) throw Error("translation " + a);
if(!/同一请求重拨|Redials within a request/.test(a)||!/未观察到内核转发记录|No core forwarding event/.test(a))throw Error("redial missing");
diagnostics.core_forwards=1;
diagnostics.first_forward_ms=22494;
diagnostics.tls_verified=true;
p.ok=true;
let b=exitProbeDetail(p);
if(!b.includes('22.5')||!/首次记录转发|First forwarding event/.test(b)||/未观察到|No core forwarding/.test(b))throw Error("incorrect timing");
if(/内核|core|dial/i.test(exitProbeDetail({duration_ms:33,diagnostics:{}})))throw Error("legacy conflation");
`)
		if b, e := c.CombinedOutput(); e != nil {
			t.Fatalf("%s: %s", lang, b)
		}
	}
}
