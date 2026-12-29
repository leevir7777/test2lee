package sbxguest

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestParseConfigFillsDefaults(t *testing.T) {
	cfg, err := ParseConfig([]byte(`{"schema_version":1,"proxy_host":"172.20.0.1","proxy_port":34617}`))
	if err != nil {
		t.Fatal(err)
	}
	for field, want := range map[string]string{
		"workspace_user": DefaultWorkspaceUser, "state_directory": DefaultStateDir,
		"dns_listen": DefaultDNSListen, "resolv_conf": DefaultResolvConf, "firewall_rules": DefaultRulesPath,
	} {
		if got := jsonField(t, cfg, field); got != want {
			t.Errorf("%s = %q, want %q", field, got, want)
		}
	}
	if len(cfg.DNSResolvers) != 1 || cfg.DNSResolvers[0] != DefaultDNSResolver {
		t.Errorf("dns_resolvers = %v", cfg.DNSResolvers)
	}
	if cfg.HeartbeatMS != DefaultHeartbeatMS {
		t.Errorf("heartbeat_interval_ms = %d", cfg.HeartbeatMS)
	}
}

func TestParseConfigRejectsInvalidInput(t *testing.T) {
	cases := map[string]string{
		"unknown field":    `{"schema_version":1,"proxy_host":"172.20.0.1","proxy_port":1,"prot":1}`,
		"schema":           `{"schema_version":2,"proxy_host":"172.20.0.1","proxy_port":1}`,
		"proxy host name":  `{"schema_version":1,"proxy_host":"host.docker.internal","proxy_port":1}`,
		"proxy port zero":  `{"schema_version":1,"proxy_host":"172.20.0.1","proxy_port":0}`,
		"proxy port high":  `{"schema_version":1,"proxy_host":"172.20.0.1","proxy_port":65536}`,
		"missing proxy":    `{"schema_version":1}`,
		"relative state":   `{"schema_version":1,"proxy_host":"172.20.0.1","proxy_port":1,"state_directory":"var/lib"}`,
		"bad tun":          `{"schema_version":1,"proxy_host":"172.20.0.1","proxy_port":1,"tun_interface":"tun0; drop"}`,
		"bad dns listen":   `{"schema_version":1,"proxy_host":"172.20.0.1","proxy_port":1,"dns_listen":"53"}`,
		"bad resolver":     `{"schema_version":1,"proxy_host":"172.20.0.1","proxy_port":1,"dns_resolvers":["1.1.1.1"]}`,
		"negative uid":     `{"schema_version":1,"proxy_host":"172.20.0.1","proxy_port":1,"proxy_uid":-1}`,
		"fast heartbeat":   `{"schema_version":1,"proxy_host":"172.20.0.1","proxy_port":1,"heartbeat_interval_ms":10}`,
		"not json":         `{`,
		"bad workspace":    `{"schema_version":1,"proxy_host":"172.20.0.1","proxy_port":1,"workspace_user":"a b"}`,
		"relative resolv":  `{"schema_version":1,"proxy_host":"172.20.0.1","proxy_port":1,"resolv_conf":"resolv.conf"}`,
		"relative rules":   `{"schema_version":1,"proxy_host":"172.20.0.1","proxy_port":1,"firewall_rules":"nftables.conf"}`,
		"relative boot id": `{"schema_version":1,"proxy_host":"172.20.0.1","proxy_port":1,"boot_id_file":"boot"}`,
	}
	for name, in := range cases {
		if _, err := ParseConfig([]byte(in)); err == nil {
			t.Errorf("%s: accepted %s", name, in)
		} else if !strings.Contains(err.Error(), "guest runtime config") {
			t.Errorf("%s: error %q does not name the config", name, err)
		}
	}
}

func TestParseConfigAcceptsIPv6Proxy(t *testing.T) {
	cfg, err := ParseConfig([]byte(`{"schema_version":1,"proxy_host":"::1","proxy_port":1080}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(RenderRuleset(cfg), `ip6 daddr ::1 tcp dport 1080`) {
		t.Errorf("ipv6 proxy not rendered:\n%s", RenderRuleset(cfg))
	}
}

func TestLoadConfigReportsPath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if _, err := LoadConfig(path); err == nil || !strings.Contains(err.Error(), path) {
		t.Errorf("missing file error = %v", err)
	}
	os.WriteFile(path, []byte(`{"schema_version":1,"proxy_host":"10.0.0.1","proxy_port":1,"prot":1}`), 0o600)
	if _, err := LoadConfig(path); err == nil || !strings.Contains(err.Error(), path) {
		t.Errorf("invalid file error = %v", err)
	}
}

func TestRenderRulesetKeepsCodeSandboxOrder(t *testing.T) {
	cfg := Config{SchemaVersion: 1, ProxyHost: "172.20.32.1", ProxyPort: 34617}
	cfg = cfg.WithDefaults()
	rules := RenderRuleset(cfg)
	order := []string{"policy drop;", `"loopback"`, `"block-ipv4-link-local"`, `"block-ipv6-link-local"`, `"dhcpv4"`, `"established-replies"`, `"host-proxy-only"`, `"host-proxy-only-udp"`, `"dns-lockdown"`, `"dns-lockdown-udp"`, `"default-deny"`}
	last := -1
	for _, want := range order {
		i := strings.Index(rules, want)
		if i < 0 {
			t.Fatalf("ruleset lacks %s:\n%s", want, rules)
		}
		if i < last {
			t.Errorf("%s comes before the previous rule:\n%s", want, rules)
		}
		last = i
	}
	// The drop rule is the last rule of the chain: only the closing braces follow.
	tail := rules[strings.LastIndex(rules, `counter drop comment "default-deny"`)+len(`counter drop comment "default-deny"`):]
	if strings.TrimSpace(tail) != "}\n}" {
		t.Errorf("something follows default-deny: %q", tail)
	}
	if !strings.Contains(rules, `ip daddr 172.20.32.1 tcp dport 34617 counter accept comment "host-proxy-only"`) {
		t.Errorf("proxy endpoint rule missing:\n%s", rules)
	}
	if !strings.Contains(rules, `oifname "lo" counter accept comment "loopback"`) {
		t.Errorf("loopback rule missing:\n%s", rules)
	}
	if strings.Contains(rules, "managed-tunnel") || strings.Contains(rules, "meta skuid") {
		t.Errorf("a tunnel or uid rule appeared although none is configured:\n%s", rules)
	}
	if !strings.Contains(rules, "\n    udp dport { 53, 853 } counter drop comment \"dns-lockdown-udp\"") {
		t.Errorf("dns lockdown missing:\n%s", rules)
	}
	if !strings.HasPrefix(rules, RulesetHeader) {
		t.Errorf("ruleset does not declare and delete the table first")
	}
}

func TestRenderRulesetTunnelAndProxyAccount(t *testing.T) {
	uid := 998
	cfg := Config{SchemaVersion: 1, ProxyHost: "172.20.32.1", ProxyPort: 34617, TunInterface: "cs-tun0", ProxyUID: &uid}
	rules := RenderRuleset(cfg)
	if !strings.Contains(rules, `oifname "cs-tun0" counter accept comment "managed-tunnel"`) {
		t.Errorf("tunnel rule missing:\n%s", rules)
	}
	if !strings.Contains(rules, `meta skuid 998 ip daddr 172.20.32.1 tcp dport 34617 counter accept comment "host-proxy-only"`) {
		t.Errorf("account rule missing:\n%s", rules)
	}
	// The tunnel rule precedes the proxy rules.
	if strings.Index(rules, `"managed-tunnel"`) > strings.Index(rules, `"host-proxy-only"`) {
		t.Errorf("managed-tunnel follows host-proxy-only")
	}
}

func TestRenderRulesetLetsOutPeerProxyPorts(t *testing.T) {
	// WSL2 distributions share one nftables: the table must accept this
	// sandbox's endpoint and every running peer's, or the agents of two
	// sandboxes overwrite each other's rules on every heartbeat.
	cfg := Config{SchemaVersion: 1, ProxyHost: "172.20.32.1", ProxyPort: 34617, PeerProxyPorts: []int{40123, 34617, 0, 70000}}.WithDefaults()
	rules := RenderRuleset(cfg)
	for _, want := range []string{
		`ip daddr 172.20.32.1 tcp dport 34617 counter accept comment "host-proxy-only"`,
		`ip daddr 172.20.32.1 udp dport 34617 counter accept comment "host-proxy-only-udp"`,
		`ip daddr 172.20.32.1 tcp dport 40123 counter accept comment "host-proxy-only"`,
		`ip daddr 172.20.32.1 udp dport 40123 counter accept comment "host-proxy-only-udp"`,
	} {
		if !strings.Contains(rules, want) {
			t.Errorf("ruleset lacks %s:\n%s", want, rules)
		}
	}
	if got := strings.Count(rules, "dport 34617 "); got != 2 {
		t.Errorf("own port appears %d times, want tcp+udp once each:\n%s", got, rules)
	}
	if strings.Contains(rules, "70000") || strings.Contains(rules, "dport 0 ") {
		t.Errorf("an out-of-range peer port was rendered:\n%s", rules)
	}
	if strings.Index(rules, "dport 40123 ") > strings.Index(rules, `"dns-lockdown"`) {
		t.Errorf("a peer proxy rule follows dns-lockdown:\n%s", rules)
	}
	if got := ProxyPorts(cfg); len(got) != 2 || got[0] != 34617 || got[1] != 40123 {
		t.Errorf("ProxyPorts = %v", got)
	}
	union := `table inet lee_sandbox {
	chain output {
		type filter hook output priority filter; policy drop;
		oifname "lo" counter accept comment "loopback"
		ip daddr 169.254.0.0/16 counter drop comment "block-ipv4-link-local"
		ip6 daddr fe80::/10 counter drop comment "block-ipv6-link-local"
		meta nfproto ipv4 udp sport 68 udp dport 67 counter accept comment "dhcpv4"
		ct direction reply ct state established,related counter accept comment "established-replies"
		ip daddr 172.20.32.1 tcp dport 34617 counter packets 1 bytes 2 accept comment "host-proxy-only"
		ip daddr 172.20.32.1 udp dport 34617 counter packets 0 bytes 0 accept comment "host-proxy-only-udp"
		ip daddr 172.20.32.1 tcp dport 40123 counter packets 0 bytes 0 accept comment "host-proxy-only"
		ip daddr 172.20.32.1 udp dport 40123 counter packets 0 bytes 0 accept comment "host-proxy-only-udp"
		tcp dport { 53, 853 } counter drop comment "dns-lockdown"
		udp dport { 53, 853 } counter drop comment "dns-lockdown-udp"
		counter drop comment "default-deny"
	}
}`
	if !RulesetEnforced(union, cfg) {
		t.Errorf("a union table was not recognised as enforced")
	}
	// A sandbox that started before its peer (its own config has no peers yet)
	// is satisfied by the union table too: it stops rewriting the table.
	older := Config{SchemaVersion: 1, ProxyHost: "172.20.32.1", ProxyPort: 40123}.WithDefaults()
	if !RulesetEnforced(union, older) {
		t.Errorf("the older sandbox rewrites a union table")
	}
	vm := older
	vm.DedicatedNetwork = true
	if RulesetEnforced(union, vm) || !RulesetEnforced(RenderRuleset(vm), vm) {
		t.Fatal("a VM must require exactly its own proxy")
	}
	vm.PeerProxyPorts = []int{34617}
	if vm.Validate() == nil || RulesetEnforced(union, vm) {
		t.Fatal("a VM configuration cannot authorize an additional proxy")
	}
	// A table missing a peer's port is not enforced.
	cfg.PeerProxyPorts = []int{40123, 40200}
	if RulesetEnforced(union, cfg) {
		t.Errorf("a table missing a peer port was recognised as enforced")
	}
	if _, err := ParseConfig([]byte(`{"schema_version":1,"proxy_host":"172.20.32.1","proxy_port":1,"peer_proxy_ports":[70000]}`)); err == nil || !strings.Contains(err.Error(), "guest runtime config") {
		t.Errorf("out-of-range peer_proxy_ports accepted: %v", err)
	}
}

func TestRenderClearOnlyRemovesTable(t *testing.T) {
	if got := RenderClear(); got != RulesetHeader {
		t.Errorf("clear = %q", got)
	}
	if strings.Contains(RenderClear(), "chain") {
		t.Errorf("clear must not define chains")
	}
}

func TestRulesetEnforced(t *testing.T) {
	cfg := Config{SchemaVersion: 1, ProxyHost: "172.20.32.1", ProxyPort: 34617}.WithDefaults()
	listing := `table inet lee_sandbox {
	chain output {
		type filter hook output priority filter; policy drop;
		oifname "lo" counter accept comment "loopback"
		ip daddr 169.254.0.0/16 counter drop comment "block-ipv4-link-local"
		ip6 daddr fe80::/10 counter drop comment "block-ipv6-link-local"
		meta nfproto ipv4 udp sport 68 udp dport 67 counter accept comment "dhcpv4"
		ct direction reply ct state established,related counter accept comment "established-replies"
		ip daddr 172.20.32.1 tcp dport 34617 counter packets 1 bytes 2 accept comment "host-proxy-only"
		ip daddr 172.20.32.1 udp dport 34617 counter packets 0 bytes 0 accept comment "host-proxy-only-udp"
		tcp dport { 53, 853 } counter drop comment "dns-lockdown"
		udp dport { 53, 853 } counter drop comment "dns-lockdown-udp"
		counter drop comment "default-deny"
	}
}`
	if !RulesetEnforced(listing, cfg) {
		t.Errorf("an enforced chain was not recognised")
	}
	for name, broken := range map[string]string{
		"changed IPv6 scope":        strings.Replace(listing, "fe80::/10", "fe80::/64", 1),
		"unexpected accept":         strings.Replace(listing, "oifname", "counter accept\n oifname", 1),
		"other UDP destination":     strings.Replace(listing, "172.20.32.1 udp", "172.20.32.2 udp", 1),
		"drop port modified":        strings.Replace(listing, "53, 853", "53, 854", 1),
		"wrong interface":           strings.Replace(listing, `"lo"`, `"eth0"`, 1),
		"accept policy":             strings.Replace(listing, "policy drop", "policy accept", 1),
		"no default deny":           strings.Replace(listing, `"default-deny"`, `"x"`, 1),
		"other port":                strings.Replace(listing, "34617", "34618", 1),
		"no dns lock":               strings.Replace(listing, `"dns-lockdown-udp"`, `"x"`, 1),
		"no tcp dns lock":           strings.Replace(listing, `"dns-lockdown"`, `"x"`, 1),
		"dual-stack DHCP exception": strings.Replace(listing, "meta nfproto ipv4 ", "", 1),
		"outgoing established":      strings.Replace(listing, "ct direction reply ", "", 1),
		"dns one family only":       strings.Replace(listing, "udp dport {", "ip daddr != 172.20.32.1 udp dport {", 1),
	} {
		if RulesetEnforced(broken, cfg) {
			t.Errorf("%s: recognised as enforced", name)
		}
	}
	tunnel := cfg
	tunnel.TunInterface = "cs-tun0"
	if RulesetEnforced(listing, tunnel) {
		t.Errorf("a chain without the tunnel rule was recognised as enforced")
	}
}

func TestResolvConfPointsAtForwarder(t *testing.T) {
	cfg := Config{SchemaVersion: 1, ProxyHost: "172.20.32.1", ProxyPort: 34617, DNSListen: "127.0.0.1:5353"}.WithDefaults()
	if got := ResolvConf(cfg); got != "nameserver 127.0.0.1\n" {
		t.Errorf("resolv.conf = %q", got)
	}
	if got := ProxyAddr(cfg); got != "172.20.32.1:34617" {
		t.Errorf("proxy addr = %q", got)
	}
}

func TestStateRoundTrip(t *testing.T) {
	cfg := Config{SchemaVersion: 1, ProxyHost: "172.20.32.1", ProxyPort: 34617, StateDirectory: t.TempDir()}
	s := NewState(cfg, "boot-1", 42)
	s.Syncs = 3
	if s.State != StateRunning || s.Firewall != FirewallSynced || s.BootID != "boot-1" || s.PID != 42 || s.StartedAt == "" {
		t.Errorf("state = %+v", s)
	}
	// The state path is a guest path: forward slashes whatever the host is.
	if StatePath(cfg) != cfg.StateDirectory+"/"+StateFileName {
		t.Errorf("state path = %s", StatePath(cfg))
	}
	if err := WriteState(cfg, s); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(StatePath(cfg)); err != nil || (runtime.GOOS != "windows" && st.Mode().Perm() != 0o600) {
		t.Errorf("state file mode: %v %v", st, err)
	}
	got, err := ReadState(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if got != s {
		t.Errorf("state = %+v, want %+v", got, s)
	}
	if _, err := ParseState([]byte("nope")); err == nil {
		t.Errorf("invalid state accepted")
	}
}

func TestConfigJSONRoundTrip(t *testing.T) {
	uid := 7
	cfg := Config{SchemaVersion: 1, SandboxID: "sbx_1", ProxyHost: "10.0.0.1", ProxyPort: 2, ProxyUsername: "sbx",
		ProxyPassword: "p", ProxyUID: &uid, TunInterface: "tun0", DNSResolvers: []string{"1.1.1.1:53"}}
	data, err := cfg.JSON()
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseConfig(data)
	if err != nil {
		t.Fatal(err)
	}
	if got.ProxyUID == nil || *got.ProxyUID != 7 || got.ProxyPassword != "p" || got.ProxyUsername != "sbx" {
		t.Errorf("round trip lost fields: %+v", got)
	}
	// Code Sandbox's names for the credentials are kept.
	if !strings.Contains(string(data), `"vm_username"`) || !strings.Contains(string(data), `"vm_password"`) {
		t.Errorf("credential keys renamed:\n%s", data)
	}
}

func jsonField(t *testing.T, v any, key string) string {
	t.Helper()
	data, _ := json.Marshal(v)
	var m map[string]any
	json.Unmarshal(data, &m)
	s, _ := m[key].(string)
	return s
}
