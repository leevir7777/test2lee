package sbx

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

func TestCLI67AnonymousHostChallenge(t *testing.T) {
	for _, status := range []string{"407 Proxy Authentication Required", "200 OK", "400 407", "4070 Wrong"} {
		t.Run(status, func(t *testing.T) {
			l, e := net.Listen("tcp4", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			defer l.Close()
			req := make(chan string, 1)
			go func() {
				c, e := l.Accept()
				if e != nil {
					req <- ""
					return
				}
				defer c.Close()
				c.SetDeadline(time.Now().Add(2 * time.Second))
				r := bufio.NewReader(c)
				var head string
				for len(head) < 1024 {
					line, e := r.ReadString('\n')
					if e != nil || line == "\r\n" {
						break
					}
					head += line
				}
				req <- head
				c.Write([]byte("HTTP/1.1 " + status + "\r\n\r\n"))
			}()
			spec := GuestProxySpec{Host: "127.0.0.1", Port: l.Addr().(*net.TCPAddr).Port, Username: "never-send", Password: "never-send"}
			if cliHostChallenge(t.Context(), spec) != strings.HasPrefix(status, "407 ") {
				t.Fatal("incorrect host challenge verdict")
			}
			select {
			case got := <-req:
				if got != "CONNECT example.invalid:443 HTTP/1.1\r\nHost: example.invalid:443\r\n" {
					t.Fatal("expected anonymous probe with no additional headers")
				}
			case <-time.After(time.Second):
				t.Fatal("missing request")
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if cliHostChallenge(ctx, GuestProxySpec{Host: "127.0.0.1", Port: 1234}) {
		t.Fatal("cancelled context")
	}
}

func TestCLI67ExactAllowCounters(t *testing.T) {
	spec := GuestProxySpec{Host: "172.24.112.1", Port: 52136}
	line := "ip daddr 172.24.112.1 tcp dport 52136 counter packets 34 bytes 500 accept comment \"host-proxy-only\""
	for _, wrong := range []string{
		strings.Replace(line, "tcp", "udp", 1), strings.Replace(line, "52136", "52135", 1),
		strings.Replace(line, "112.1", "112.2", 1), strings.Replace(line, "34", "-1", 1),
		strings.Replace(line, "accept", "drop", 1), line + "\n" + line,
	} {
		if _, ok := cliAllowPackets(wrong, spec); ok {
			t.Error("accepted ambiguous or unrelated counter", wrong)
		}
	}
	if n, ok := cliAllowPackets("chain output {\n meta skuid 998 "+line+"\n}", spec); !ok || n != 34 {
		t.Fatal(n, ok)
	}
}

func TestCLI67LockedServiceRules(t *testing.T) {
	data := renderSingboxConfig(Ports{}, map[string]any{"type": "socks", "server": "192.0.2.1"}, "user", "password", "secret", t.TempDir(), nil)
	var config singboxConfig
	if err := json.Unmarshal(data, &config); err != nil {
		t.Fatal(err)
	}
	for _, rule := range config.Route.Rules {
		if rule.Action == "reject" && rule.Protocol != "dns" {
			t.Fatal("unexpected reject without telemetry settings", rule)
		}
		if rule.Outbound == "proxy-out" && !slices.Equal(rule.DomainSuffix, LockedProxyDomains) {
			t.Fatal(rule)
		}
	}
	for _, raw := range []string{"api.anthropic.com", "Anthropic.com", "*.claude.ai", "*.ai", "com", "claudeusercontent.com", "*.api.claude.com"} {
		if validateBypassRulesJSON("[\""+raw+"\"]") == nil {
			t.Error("service eligible for DIRECT", raw)
		}
	}
	for _, raw := range []string{"example.ai", "corp.example.com", "notclaude.ai", "10.0.0.0/8"} {
		if e := validateBypassRuleValue(raw); e != nil {
			t.Error(e)
		}
	}
	for _, empty := range []bool{false, true} {
		names := []string{"test-node"}
		proxies := []map[string]any{{"server": "test.invalid", "name": names[0]}}
		want := clashGroup
		if empty {
			names = nil
			proxies = nil
			want = "REJECT"
		}
		data := renderClashConfig(Ports{}, proxies, names, "user", "password", "secret", []string{"internal.test"}, []string{"statsig.anthropic.com"})
		var c struct {
			Rules []string `yaml:"rules"`
		}
		if e := yaml.Unmarshal(data, &c); e != nil {
			t.Fatal(e)
		}
		direct := slices.Index(c.Rules, "DOMAIN-SUFFIX,internal.test,DIRECT")
		if direct <= 0 || c.Rules[0] != "DOMAIN-SUFFIX,statsig.anthropic.com,REJECT" || c.Rules[len(c.Rules)-1] != "MATCH,"+want {
			t.Fatal(c.Rules)
		}
		for _, d := range LockedProxyDomains {
			if i := slices.Index(c.Rules, "DOMAIN-SUFFIX,"+d+","+want); i <= 0 || i >= direct {
				t.Fatal(c.Rules)
			}
		}
	}
}
