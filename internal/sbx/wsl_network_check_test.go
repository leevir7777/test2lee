package sbx

import (
	"github.com/leevir7777/Lee-sandbox/internal/sbxguest"
	"strings"
	"testing"
)

func TestSharedProxyRules42(t *testing.T) {
	c := sbxguest.Config{ProxyPort: 31001, ProxyHost: "172.19.1.1", PeerProxyPorts: []int{31002}}.WithDefaults()
	normal := sbxguest.RenderRuleset(c)
	active := strings.ReplaceAll(normal, "counter accept", "counter packets 123 bytes 987 accept")
	for _, s := range []string{normal, active} {
		if !sharedProxyRulesMatch(s, c) {
			t.Fatal("healthy rules rejected")
		}
	}
	for _, s := range []string{
		strings.ReplaceAll(active, "172.19.1.1", "172.19.1.11"),
		strings.ReplaceAll(active, "policy drop", "policy accept"),
		strings.ReplaceAll(active, "udp dport 31002", "udp dport 31003"),
		strings.ReplaceAll(active, "tcp dport 31001", "tcp dport 31002"),
		active + "ip daddr 172.19.1.1 tcp dport 31222 counter accept comment \"host-proxy-only\"\n",
	} {
		if sharedProxyRulesMatch(s, c) {
			t.Fatal("unverified rules accepted")
		}
	}
	c.PeerProxyPorts = nil
	if sharedProxyRulesMatch(active, c) {
		t.Fatal("unexpected extra member accepted")
	}
}
