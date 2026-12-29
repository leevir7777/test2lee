package sbxguest

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// RulesetHeader opens every nftables file: the table is declared and deleted
// first, so that applying it never fails on a table that is already there.
const RulesetHeader = `#!/usr/sbin/nft -f
table inet lee_sandbox
delete table inet lee_sandbox

`

// RenderRuleset is the nftables ruleset firewall-sync applies. It is Code
// Sandbox's nftables.conf rule for rule, with our table name: the output chain
// drops by default, and only loopback, DHCP, established replies, the managed
// tunnel when there is one, and the host proxy endpoint let packets out. DNS
// to anywhere but the host proxy is dropped, so that names can only be
// resolved through the proxy path. The rules keep Code Sandbox's comment
// names, which is what the host verifies the chain by.
func RenderRuleset(c Config) string {
	c = c.WithDefaults()
	host := c.ProxyHost
	daddr := "ip daddr"
	if strings.Contains(host, ":") {
		daddr = "ip6 daddr"
	}
	var b strings.Builder
	b.WriteString(RulesetHeader)
	b.WriteString("table inet lee_sandbox {\n")
	b.WriteString("  chain output {\n")
	b.WriteString("    type filter hook output priority filter; policy drop;\n\n")
	b.WriteString("    oifname \"lo\" counter accept comment \"loopback\"\n\n")
	b.WriteString("    # Never allow link-local metadata endpoints, even from the tunnel daemon.\n")
	b.WriteString("    ip daddr 169.254.0.0/16 counter drop comment \"block-ipv4-link-local\"\n")
	b.WriteString("    ip6 daddr fe80::/10 counter drop comment \"block-ipv6-link-local\"\n\n")
	b.WriteString("    # DHCP is required before the tunnel can be established after boot.\n")
	b.WriteString("    meta nfproto ipv4 udp sport 68 udp dport 67 counter accept comment \"dhcpv4\"\n\n")
	b.WriteString("    # Replies for host-initiated SSH and runtime control connections.\n")
	b.WriteString("    ct direction reply ct state established,related counter accept comment \"established-replies\"\n\n")
	if c.TunInterface != "" {
		b.WriteString("    # Unprivileged applications may leave only through the managed TUN.\n")
		fmt.Fprintf(&b, "    oifname %q counter accept comment \"managed-tunnel\"\n\n", c.TunInterface)
	}
	b.WriteString("    # Only the host sing-box proxy may be reached (PRX-05).\n")
	// WSL2 distributions share one network namespace, so one table serves every
	// running sandbox: this sandbox's endpoint and its peers' are let out.
	for _, port := range ProxyPorts(c) {
		if c.ProxyUID != nil {
			fmt.Fprintf(&b, "    meta skuid %d %s %s tcp dport %d counter accept comment \"host-proxy-only\"\n", *c.ProxyUID, daddr, host, port)
			fmt.Fprintf(&b, "    meta skuid %d %s %s udp dport %d counter accept comment \"host-proxy-only-udp\"\n", *c.ProxyUID, daddr, host, port)
		} else {
			fmt.Fprintf(&b, "    %s %s tcp dport %d counter accept comment \"host-proxy-only\"\n", daddr, host, port)
			fmt.Fprintf(&b, "    %s %s udp dport %d counter accept comment \"host-proxy-only-udp\"\n", daddr, host, port)
		}
	}
	b.WriteString("\n")
	// The exact host proxy endpoints have already been admitted. A family
	// specific daddr filter here would miss the other family and DNS to
	// unapproved ports on the proxy host itself.
	b.WriteString("    tcp dport { 53, 853 } counter drop comment \"dns-lockdown\"\n")
	b.WriteString("    udp dport { 53, 853 } counter drop comment \"dns-lockdown-udp\"\n\n")
	b.WriteString("    counter drop comment \"default-deny\"\n")
	b.WriteString("  }\n}\n")
	return b.String()
}

// RenderClear is the nftables file firewall-clear applies: it removes the
// table and with it every restriction the agent installed.
func RenderClear() string { return RulesetHeader }

// ResolvConf is the resolver configuration the daemon installs while it runs:
// every name is resolved by the agent, which carries the query through the proxy.
func ResolvConf(c Config) string {
	host, _, _ := net.SplitHostPort(c.WithDefaults().DNSListen)
	return "nameserver " + host + "\n"
}

// ProxyPorts lists every host proxy port the ruleset has to let out: this
// sandbox's own first, then the peers', deduplicated and in range.
func ProxyPorts(c Config) []int {
	seen := map[int]bool{}
	var out []int
	for _, p := range append([]int{c.ProxyPort}, c.PeerProxyPorts...) {
		if p < 1 || p > 65535 || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

// ProxyAddr is the proxy endpoint in host:port form.
func ProxyAddr(c Config) string {
	return netip.AddrPortFrom(netip.MustParseAddr(c.ProxyHost), uint16(c.ProxyPort)).String()
}

// RuleComments are the comments the output chain carries, in order. The daemon
// verifies an applied ruleset by them.
var RuleComments = []string{"loopback", "block-ipv4-link-local", "block-ipv6-link-local", "dhcpv4", "established-replies", "managed-tunnel", "host-proxy-only", "host-proxy-only-udp", "dns-lockdown", "dns-lockdown-udp", "default-deny"}

// RulesetEnforced reports whether the output of `nft list chain inet
// lee_sandbox output` carries the drop policy and every rule the configuration
// needs. A chain without "policy drop" is not enforcing anything.
func RulesetEnforced(listing string, c Config) bool {
	if !strings.Contains(listing, "policy drop") {
		return false
	}
	for _, want := range []string{"loopback", "host-proxy-only", "default-deny"} {
		if !strings.Contains(listing, `comment "`+want+`"`) {
			return false
		}
	}
	// A heartbeat must replace older, broader exceptions even when their
	// comments are identical. nft inserts live counters before each verdict.
	required := map[string]string{
		"dhcpv4":              "meta nfproto ipv4 udp sport 68 udp dport 67",
		"established-replies": "ct direction reply ct state ",
		"dns-lockdown":        "tcp dport ",
		"dns-lockdown-udp":    "udp dport ",
	}
	for _, line := range strings.Split(listing, "\n") {
		for comment, prefix := range required {
			verdict := "drop"
			if comment == "dhcpv4" || comment == "established-replies" {
				verdict = "accept"
			}
			if strings.HasPrefix(strings.TrimSpace(line), prefix) && strings.Contains(line, verdict+` comment "`+comment+`"`) {
				delete(required, comment)
			}
		}
	}
	if len(required) != 0 {
		return false
	}
	if c.TunInterface != "" && !strings.Contains(listing, `comment "managed-tunnel"`) {
		return false
	}
	for _, port := range ProxyPorts(c) {
		if !strings.Contains(listing, fmt.Sprintf("dport %d ", port)) && !strings.Contains(listing, fmt.Sprintf("dport %d\n", port)) {
			return false
		}
	}
	return true
}
