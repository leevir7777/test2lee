package sbx

import (
	"github.com/leevir7777/Lee-sandbox/internal/sbxguest"
	"strings"
	"testing"
)

func TestLimaArmRelayBindings(t *testing.T) {
	cfg := sbxguest.Config{SchemaVersion: 1, DedicatedNetwork: true, WorkspaceUser: "workspace",
		ProxyHost: limaGateway, ProxyPort: 25080, ProxyUsername: "local-qa-only",
		ProxyPassword: "sentinel-do-not-render", TunInterface: limaArmTunName}
	script, err := renderLimaArmTunnel(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{cfg.ProxyUsername, cfg.ProxyPassword, "@PORT@", "@GATEWAY@", "ip route replace", "network.host", "rp_filter=0", "/etc/systemd/system/"} {
		if strings.Contains(script, part) {
			t.Fatal("unexpected content in the install script")
		}
	}
	for _, part := range []string{"BindsTo=lee-sandbox-guestd.service", "BindsTo=lee-tun.service", "user + \"-\" + user",
		"/run/systemd/system/lee-tun.service", "/run/systemd/system/lee-login.service.d/lee-network.conf",
		`ip("-4", "rule", "add", *return_rule())`, `ip("-4", "rule", "del", *return_rule()`, "CAP_NET_ADMIN", "auto_route\": False", limaArmTunSHA, limaArmTunName, limaGateway, "25080"} {
		if !strings.Contains(script, part) {
			t.Fatal("missing binding", part)
		}
	}
	for _, test := range []struct {
		host string
		port int
		peer []int
	}{
		{"127.0.0.1", 25080, nil}, {"192.168.5.2\n", 25080, nil}, {"invalid", 25080, nil},
		{"192.168.5.2", 1023, nil}, {"::1", 443, nil}, {limaGateway, 65536, nil}, {limaGateway, 25080, []int{25081}},
	} {
		bad := cfg
		bad.ProxyHost, bad.ProxyPort, bad.PeerProxyPorts = test.host, test.port, test.peer
		if _, err := renderLimaArmTunnel(bad); err == nil {
			t.Fatal("unexpected relay accepted")
		}
	}
	rules := sbxguest.RenderRuleset(cfg)
	tun := strings.Index(rules, "managed-tunnel")
	if tun <= strings.Index(rules, "dns-lockdown-udp") || tun >= strings.Index(rules, "default-deny") || !sbxguest.RulesetEnforced(rules, cfg) {
		t.Fatal("unexpected tunnel order")
	}
	if sbxguest.RulesetEnforced(strings.Replace(rules, limaArmTunName, "eth0", 1), cfg) {
		t.Fatal("wrong interface accepted")
	}
}
