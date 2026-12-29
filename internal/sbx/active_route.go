package sbx

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"go.yaml.in/yaml/v3"
	"os"
	"path/filepath"
)

// Check only the selected node. A different member of the pool being
// unavailable does not invalidate the active sandbox's route.
func (s *Service) confirmClashOutbound(sb *Sandbox, p Ports) (string, error) {
	invalid := errors.New("proxy_unavailable: 运行中的节点配置与沙箱不一致，请在总览中重启网络组件")
	dir := s.Paths.BrowserDir(sb.ID)
	rec, err := readProxyPIDRecord(clashPIDPath(dir))
	if err != nil || rec == nil || filepath.Clean(rec.ConfigPath) != filepath.Join(dir, "host-clash.yaml") {
		return "", invalid
	}
	b, err := os.ReadFile(rec.ConfigPath)
	if err != nil || (rec.ConfigSHA256 != "" && rec.ConfigSHA256 != fmt.Sprintf("%x", sha256.Sum256(b))) {
		return "", invalid
	}
	var cfg struct {
		Port       int              `yaml:"socks-port"`
		Controller string           `yaml:"external-controller"`
		Secret     string           `yaml:"secret"`
		Nodes      []map[string]any `yaml:"proxies"`
		Rules      []string         `yaml:"rules"`
	}
	if yaml.Unmarshal(b, &cfg) != nil || cfg.Port != p.BrowserSocks || cfg.Controller != fmt.Sprintf("127.0.0.1:%d", p.ClashAPI) || cfg.Secret != clashSecret(sb) || len(cfg.Rules) == 0 || cfg.Rules[len(cfg.Rules)-1] != "MATCH,"+clashGroup {
		return "", invalid
	}
	pool, err := s.poolEgresses(sb)
	if err != nil {
		return "", invalid
	}
	expected, _, ids, _ := clashNodes(pool)
	want := ids[sb.CustomEgressID]
	if want == "" {
		return "", invalid
	}
	var actual map[string]any
	for _, node := range cfg.Nodes {
		if node["name"] == want {
			if actual != nil {
				return "", invalid
			}
			actual = node
		}
	}
	if actual == nil {
		return "", invalid
	}
	index := 0
	for _, eg := range pool {
		if isVLESSLink(eg.NodeLink) {
			index++
		}
		if eg.ID != sb.CustomEgressID {
			continue
		}
		if isVLESSLink(eg.NodeLink) {
			port, ok := actual["port"].(int)
			if !ok || port <= 0 || port > 65535 || actual["server"] != "127.0.0.1" || actual["type"] != "socks5" || len(actual) != 4 {
				return "", invalid
			}
			if !verifyRelayAt(dir, sb, eg, index, port, rec.ConfigSHA256 != "") {
				return "", invalid
			}
			return want, nil
		}
		for _, candidate := range expected {
			if candidate["name"] != want {
				continue
			}
			// Round-trip both maps through the same YAML representation to
			// compare numeric fields and aliases independent of their Go types.
			x, e1 := yaml.Marshal(candidate)
			y, e2 := yaml.Marshal(actual)
			if e1 == nil && e2 == nil && bytes.Equal(x, y) {
				return want, nil
			}
		}
	}
	return "", invalid
}

// Legacy Mihomo started before config digests were recorded can still be
// verified by byte-for-byte re-rendering of the selected sidecar configuration.
func verifyRelayAt(dir string, sb *Sandbox, eg *Egress, index, port int, requireHash bool) bool {
	prefix := filepath.Join(dir, fmt.Sprintf("host-xray-%d", index))
	rec, e := readProxyPIDRecord(prefix + ".pid")
	if e != nil || rec == nil || rec.SandboxID != sb.ID || rec.Generation != proxyGeneration(sb) || rec.Role != proxyRoleXray || filepath.Clean(rec.ConfigPath) != prefix+".json" {
		return false
	}
	if st, _ := classifyProxyPIDBasic(rec, prefix+".pid"); st != proxyStateOwn || !proxyPortOwnersMatch(rec.PID, port) {
		return false
	}
	ob, e := vlessOutbound(eg.NodeLink)
	if e != nil {
		return false
	}
	b, e := os.ReadFile(rec.ConfigPath)
	if e != nil || !bytes.Equal(b, renderXrayConfig(port, ob)) {
		return false
	}
	return (rec.ConfigSHA256 == "" && !requireHash) || rec.ConfigSHA256 == fmt.Sprintf("%x", sha256.Sum256(b))
}
