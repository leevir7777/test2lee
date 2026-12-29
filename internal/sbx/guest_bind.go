package sbx

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

// The host terminal and mirrored WSL use loopback. NAT guests reach a
// private address assigned to Windows' own WSL virtual adapter. Never
// interpret a guest-supplied gateway or a physical LAN as a bind address.
func wslAdapterIP(name string, addr net.IP) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if n != "vethernet (wsl)" && n != "vethernet (wsl (hyper-v firewall))" {
		return false
	}
	return addr.To4() != nil && addr.IsPrivate()
}
func guestBindAddresses() []string {
	out := []string{"127.0.0.1"}
	ifaces, err := net.Interfaces()
	if err != nil {
		return out
	}
	extra := map[string]bool{}
	for _, nic := range ifaces {
		if nic.Flags&net.FlagUp == 0 || nic.Flags&net.FlagLoopback != 0 {
			continue
		}
		if !strings.HasPrefix(strings.ToLower(nic.Name), "vethernet (wsl") {
			continue
		}
		ips, err := nic.Addrs()
		if err != nil {
			continue
		}
		for _, a := range ips {
			ip, _, e := net.ParseCIDR(a.String())
			if e == nil && wslAdapterIP(nic.Name, ip) {
				extra[ip.String()] = true
			}
		}
	}
	for addr := range extra {
		out = append(out, addr)
	}
	sort.Strings(out[1:])
	return out
}

func guestBindingsCurrent(dir, kernel string, port int, sb *Sandbox) bool {
	return guestBindingStatus(dir, kernel, port, sb, guestBindAddresses()) == ProbeOK
}

// Both kernels render one authenticated mixed listener per host address.
// Never return parse diagnostics, which can contain credentials or node URLs.
func guestBindingStatus(dir, kernel string, port int, sb *Sandbox, hosts []string) string {
	if sb == nil || len(hosts) == 0 || port < 1 || port > 65535 {
		return ProbeUnknown
	}
	user, password := vmSocksCredential(sb)
	if strings.TrimSpace(password) == "" {
		return ProbeUnknown
	}
	var cfg struct {
		Listeners []struct {
			Listen string           `json:"listen" yaml:"listen"`
			Type   string           `json:"type" yaml:"type"`
			Port   int              `json:"listen_port" yaml:"port"`
			Users  []map[string]any `json:"users" yaml:"users"`
		} `json:"inbounds" yaml:"listeners"`
	}
	switch kernel {
	case KernelSingbox:
		data, err := os.ReadFile(filepath.Join(dir, "host-singbox.json"))
		if err != nil || json.Unmarshal(data, &cfg) != nil {
			return ProbeUnknown
		}
	case KernelClash:
		data, err := os.ReadFile(filepath.Join(dir, "host-clash.yaml"))
		if err != nil || len(bytes.TrimSpace(data)) == 0 || yaml.Unmarshal(data, &cfg) != nil {
			return ProbeUnknown
		}
	default:
		return ProbeUnknown
	}
	expected := make(map[string]bool, len(hosts))
	for _, ip := range hosts {
		expected[ip] = true
	}
	for _, in := range cfg.Listeners {
		if in.Port != port {
			continue
		}
		if in.Type != "mixed" || !expected[in.Listen] || len(in.Users) != 1 ||
			in.Users[0]["username"] != user || in.Users[0]["password"] != password {
			return ProbeFail
		}
		delete(expected, in.Listen)
	}
	if len(expected) != 0 {
		return ProbeFail
	}
	return ProbeOK
}
