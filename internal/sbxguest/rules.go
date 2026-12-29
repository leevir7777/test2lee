package sbxguest

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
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
	if c.TunInterface != "" && !c.DedicatedNetwork {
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
	// A dedicated VM uses guestd for DNS. A TUN must never grant an
	// application a second path to off-guest DNS or DNS-over-TLS.
	if c.DedicatedNetwork && c.TunInterface != "" {
		fmt.Fprintf(&b, "    oifname %q counter accept comment \"managed-tunnel\"\n\n", c.TunInterface)
	}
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

// Compare the entire managed chain. Ignore counters and only the ordering of
// the contiguous host proxy rules. nft may list the same state set in either
// order. Keep the drop/accept rules and their positions significant.
func normalizedGuestChain(text string) ([]string, []int) {
	var chain, proxy []string
	var ports []int
	for _, line := range strings.Split(strings.TrimPrefix(text, RulesetHeader), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if k := slices.Index(fields, "counter"); k >= 0 && len(fields) > k+5 && fields[k+1] == "packets" && fields[k+3] == "bytes" {
			if _, err := strconv.ParseUint(fields[k+2], 10, 64); err != nil {
				return nil, nil
			}
			if _, err := strconv.ParseUint(fields[k+4], 10, 64); err != nil {
				return nil, nil
			}
			fields = slices.Delete(fields, k+1, k+5)
		}
		line = strings.Join(fields, " ")
		if strings.Contains(line, `comment "host-proxy-only`) {
			k := slices.Index(fields, "dport")
			if k < 0 || k+1 >= len(fields) {
				return nil, nil
			}
			port, err := strconv.ParseUint(fields[k+1], 10, 16)
			if err != nil || port == 0 {
				return nil, nil
			}
			ports = append(ports, int(port))
			proxy = append(proxy, line)
			continue
		}
		if len(proxy) > 0 {
			slices.Sort(proxy)
			chain = append(chain, proxy...)
			proxy = nil
		}
		line = strings.Replace(line, "ct state related,established ", "ct state established,related ", 1)
		line = strings.Replace(line, "hook output priority 0;", "hook output priority filter;", 1)
		chain = append(chain, line)
	}
	if len(proxy) != 0 {
		return nil, nil
	}
	return chain, ports
}

// CompareRuleset reports exact equality and safe WSL peer coverage.
// A repair may remove whole TCP/UDP pairs on the same host and UID. Re-render
// the union and require exact equality to reject missing, broadened, partial,
// duplicate or unrelated rules. A normal join has already published its own
// candidate rules before the other agents are asked to reload.
func CompareRuleset(listing string, cfg Config) (exact, safe bool) {
	if cfg.ProxyPort < 1 || cfg.ProxyPort > 65535 || cfg.DedicatedNetwork && len(cfg.PeerProxyPorts) != 0 {
		return false, false
	}
	have, ports := normalizedGuestChain(listing)
	if len(have) == 0 || len(ports) == 0 {
		return false, false
	}
	want, _ := normalizedGuestChain(RenderRuleset(cfg))
	if slices.Equal(have, want) {
		return true, true
	}
	if cfg.DedicatedNetwork {
		return false, false
	}
	cfg.PeerProxyPorts = append(slices.Clone(cfg.PeerProxyPorts), ports...)
	expanded, _ := normalizedGuestChain(RenderRuleset(cfg))
	return false, slices.Equal(have, expanded)
}

// RulesetEnforced validates the same chain on startup and every heartbeat.
func RulesetEnforced(listing string, c Config) bool {
	_, safe := CompareRuleset(listing, c)
	return safe
}
