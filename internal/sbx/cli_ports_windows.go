package sbx

import (
	"slices"
	"strconv"
	"strings"
)

// Never subtract an arbitrary set from a user-defined filter. prior contains
// only old per-port Lee allowances jointly verified in both policy stores.
// Reconstruct the complete expected old and new ranges for equality checks.
func (g cliGrant) publicPorts(exclude bool) string {
	if g.prior == "" {
		if exclude {
			return cliPublicExclusion(g.port)
		}
		return "*"
	}
	if g.port < 1024 || g.port > 65535 || len(g.prior) > 4096 {
		return ""
	}
	var ports []int
	for _, v := range strings.Split(g.prior, ",") {
		p, e := strconv.Atoi(v)
		if e != nil || strconv.Itoa(p) != v || p < 1024 || p > 65535 || p == g.port || len(ports) > 0 && p <= ports[len(ports)-1] {
			return ""
		}
		ports = append(ports, p)
	}
	if exclude {
		ports = append(ports, g.port)
		slices.Sort(ports)
	}
	var ranges []string
	add := func(first, last int) {
		if first > last {
			return
		}
		value := strconv.Itoa(first)
		if first != last {
			value += "-" + strconv.Itoa(last)
		}
		ranges = append(ranges, value)
	}
	start := 1
	for _, p := range ports {
		add(start, p-1)
		start = p + 1
	}
	add(start, 65535)
	return strings.Join(ranges, ",")
}

func (g cliGrant) matchesPublicPorts(values []string, exclude bool) bool {
	if g.prior == "" {
		return cliPublicPortsMatch(values, g.port, exclude)
	}
	expected := g.publicPorts(exclude)
	if expected == "" || len(values) == 0 {
		return false
	}
	parts := strings.Split(strings.Join(values, ","), ",")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	want := strings.Split(expected, ",")
	slices.Sort(parts)
	slices.Sort(want)
	return slices.Equal(parts, want)
}
