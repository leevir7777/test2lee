package sbx

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
)

// ProxySnapshot is the minimal runtime state needed to materialize a restored
// line pool and verify the effective selection. It deliberately does not
// depend on a particular kernel: mihomo exposes selector APIs, while sing-box
// is verified from its actually rendered configuration, process identity and
// control-plane version/state.
type ProxySnapshot struct {
	Sandbox        *Sandbox
	EgressID       string
	ExpectedEgress *Egress
	ConfigPath     string
}

// ProxyMaterialization is the durable-ish readback result of one materialize
// or selection verification step. Verified=false with Degraded=true means the
// state was written but could not be proven; callers must not mark recovery
// complete.
type ProxyMaterialization struct {
	Kernel            string `json:"kernel,omitempty"`
	ConfigPath        string `json:"config_path,omitempty"`
	ConfigSHA256      string `json:"config_sha256,omitempty"`
	ProcessOwned      bool   `json:"process_owned,omitempty"`
	ControlResponding bool   `json:"control_responding,omitempty"`
	SelectedOutbound  string `json:"selected_outbound,omitempty"`
	EffectiveOutbound string `json:"effective_outbound,omitempty"`
	ExpectedServer    string `json:"expected_server,omitempty"`
	Verified          bool   `json:"verified"`
	Degraded          bool   `json:"degraded,omitempty"`
	Reason            string `json:"reason,omitempty"`
}

// ProxyDataPlaneResult is the optional real traffic probe result. It wraps
// the existing strict sandbox proxy probe so callers do not confuse control
// plane readback with a successful data-plane path.
type ProxyDataPlaneResult struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
	IP    string `json:"ip,omitempty"`
}

var proxyDataPlaneProbe = func(s *Service, ctx context.Context, sb *Sandbox) ProxyDataPlaneResult {
	info := s.probeSandboxProxyStrict(ctx, sb)
	return ProxyDataPlaneResult{OK: info.OK, Error: info.Error, IP: info.IP}
}

var proxyControlVersion = func(ports Ports, secret string) (string, bool) {
	return proxyVersion(ports, secret)
}

// proxyClassifyPIDBasic is a test seam for process-identity classification.
// Production still uses the real executable/start-time/config matching.
var proxyClassifyPIDBasic = classifyProxyPIDBasic

func (s *Service) proxySnapshot(sb *Sandbox, egressID string) ProxySnapshot {
	snap := ProxySnapshot{Sandbox: sb, EgressID: egressID}
	if sb != nil {
		snap.ConfigPath = filepath.Join(s.Paths.BrowserDir(sb.ID), "host-singbox.json")
		if egressID != "" {
			if eg, err := s.Store.GetEgress(egressID); err == nil {
				snap.ExpectedEgress = eg
			}
		}
		if snap.ExpectedEgress == nil && sb.CustomEgressID != "" {
			if eg, err := s.Store.GetEgress(sb.CustomEgressID); err == nil {
				snap.ExpectedEgress = eg
			}
		}
	}
	return snap
}

// ProxyMaterialize rebuilds/refresh the runtime configuration for a restored
// pool and proves that the expected outbound is available/selected. Test
// seams retain deterministic simulation; production code never returns a
// synthetic success for an unverifiable non-Mihomo kernel.
func (s *Service) ProxyMaterialize(ctx context.Context, snapshot ProxySnapshot) (result *ProxyMaterialization, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			result = &ProxyMaterialization{Degraded: true, Reason: fmt.Sprintf("代理物化验证内部异常: %v", recovered)}
			err = fmt.Errorf("代理物化验证内部异常: %v", recovered)
		}
	}()
	if snapshot.Sandbox == nil {
		return nil, errors.New("代理物化缺少沙箱")
	}
	if s.materializeEgressPoolHook != nil {
		if err := s.materializeEgressPoolHook(snapshot.Sandbox, snapshot.EgressID); err != nil {
			return &ProxyMaterialization{Kernel: s.kernel(snapshot.Sandbox), Degraded: true, Reason: err.Error()}, err
		}
		return &ProxyMaterialization{Verified: true, ProcessOwned: true}, nil
	}
	return s.proxyMaterializeRuntime(ctx, snapshot)
}

func (s *Service) proxyMaterializeRuntime(ctx context.Context, snapshot ProxySnapshot) (*ProxyMaterialization, error) {
	sb := snapshot.Sandbox
	kernel := s.kernel(sb)
	res := &ProxyMaterialization{Kernel: kernel, ConfigPath: snapshot.ConfigPath}
	if sb.Status != StatusRunning {
		res.Verified = true
		res.Reason = "stopped sandbox: no live proxy to materialize"
		return res, nil
	}
	if kernel == KernelClash {
		if err := s.refreshPool(sb); err != nil {
			res.Degraded = true
			res.Reason = err.Error()
			return res, err
		}
		if s.refreshPoolHook != nil {
			res.Verified = true
			res.Reason = "test refresh seam: selector ownership simulated"
			return res, nil
		}
		expected := snapshot.EgressID
		if expected == "" && snapshot.ExpectedEgress != nil {
			expected = snapshot.ExpectedEgress.ID
		}
		node := s.clashNameOf(sb, expected)
		if node == "" {
			err := fmt.Errorf("无法解析出口 %s 的内核节点名", expected)
			res.Degraded = true
			res.Reason = err.Error()
			return res, err
		}
		ports, err := s.Paths.LookupPorts(sb.ID)
		if err != nil {
			res.Degraded = true
			res.Reason = err.Error()
			return res, err
		}
		has, err := ClashSelectorHasNode(ports, clashSecret(sb), clashGroup, node)
		if err != nil {
			res.Degraded = true
			res.Reason = "读取 selector 节点列表失败: " + err.Error()
			return res, err
		}
		if !has {
			err = fmt.Errorf("重建后的 selector 仍不含节点 %s（内核名 %s）", expected, node)
			res.Degraded = true
			res.Reason = err.Error()
			return res, err
		}
		res.SelectedOutbound = node
		res.EffectiveOutbound = node
		res.Verified = true
		res.ProcessOwned = true
		res.ControlResponding = true
		return res, nil
	}

	// sing-box/xray: there is no pool selector API. The durable proof is the
	// actual config file's outbound/route final plus PID ownership and the
	// Clash-compatible control endpoint version.
	if err := s.verifySingboxRuntime(snapshot, res); err != nil {
		res.Degraded = true
		res.Reason = err.Error()
		return res, err
	}
	return res, nil
}

// VerifyEffectiveSelection reads the current effective selection after a
// switch. For Mihomo this is the selector readback; for sing-box it combines
// rendered config, process identity and control-plane status.
func (s *Service) VerifyEffectiveSelection(ctx context.Context, snapshot ProxySnapshot) (result *ProxyMaterialization, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			result = &ProxyMaterialization{Degraded: true, Reason: fmt.Sprintf("选择回读内部异常: %v", recovered)}
			err = fmt.Errorf("选择回读内部异常: %v", recovered)
		}
	}()
	if snapshot.Sandbox == nil {
		return nil, errors.New("选择回读缺少沙箱")
	}
	if s.verifyEgressActiveHook != nil {
		expected := snapshot.EgressID
		if expected == "" && snapshot.ExpectedEgress != nil {
			expected = snapshot.ExpectedEgress.ID
		}
		if err := s.verifyEgressActiveHook(snapshot.Sandbox, expected); err != nil {
			return &ProxyMaterialization{Degraded: true, Reason: err.Error()}, err
		}
		return &ProxyMaterialization{Verified: true, ProcessOwned: true, ControlResponding: true}, nil
	}
	return s.verifyEffectiveSelectionRuntime(ctx, snapshot)
}

func (s *Service) verifyEffectiveSelectionRuntime(ctx context.Context, snapshot ProxySnapshot) (*ProxyMaterialization, error) {
	sb := snapshot.Sandbox
	kernel := s.kernel(sb)
	res := &ProxyMaterialization{Kernel: kernel, ConfigPath: snapshot.ConfigPath}
	if sb.Status != StatusRunning {
		res.Verified = true
		res.Reason = "stopped sandbox: selection persisted in DB"
		return res, nil
	}
	if kernel == KernelClash {
		expected := snapshot.EgressID
		if expected == "" && snapshot.ExpectedEgress != nil {
			expected = snapshot.ExpectedEgress.ID
		}
		node := s.clashNameOf(sb, expected)
		if node == "" {
			err := fmt.Errorf("无法解析出口 %s 的内核节点名", expected)
			res.Degraded = true
			res.Reason = err.Error()
			return res, err
		}
		ports, err := s.Paths.LookupPorts(sb.ID)
		if err != nil {
			res.Degraded = true
			res.Reason = err.Error()
			return res, err
		}
		now, err := ClashSelected(ports, clashSecret(sb))
		if err != nil {
			res.Degraded = true
			res.Reason = "控制面回读当前选择失败: " + err.Error()
			return res, err
		}
		if now != node {
			err = fmt.Errorf("控制面当前节点为 %q，期望 %q", now, node)
			res.Degraded = true
			res.Reason = err.Error()
			return res, err
		}
		res.SelectedOutbound = now
		res.EffectiveOutbound = now
		res.Verified = true
		res.ControlResponding = true
		return res, nil
	}
	if err := s.verifySingboxRuntime(snapshot, res); err != nil {
		res.Degraded = true
		res.Reason = err.Error()
		return res, err
	}
	return res, nil
}

// ProbeDataPlane performs a real sandbox-path probe when the runtime is up.
// Control-plane verification alone never upgrades a data-plane failure.
func (s *Service) ProbeDataPlane(ctx context.Context, snapshot ProxySnapshot) (ProxyDataPlaneResult, error) {
	if snapshot.Sandbox == nil {
		return ProxyDataPlaneResult{}, errors.New("数据面探测缺少沙箱")
	}
	if snapshot.Sandbox.Status != StatusRunning {
		return ProxyDataPlaneResult{OK: false, Error: "沙箱未运行，无法探测数据面"}, nil
	}
	return proxyDataPlaneProbe(s, ctx, snapshot.Sandbox), nil
}

// verifySingboxRuntime binds the selected route to the actual running process.
// For VLESS the sing-box outbound is the local SOCKS listener, not the node.
// Match both legs, including the specific sidecar process and its listener.
func (s *Service) verifySingboxRuntime(snapshot ProxySnapshot, res *ProxyMaterialization) error {
	sb, eg := snapshot.Sandbox, snapshot.ExpectedEgress
	if sb == nil || eg == nil || (snapshot.EgressID != "" && snapshot.EgressID != eg.ID) {
		return errors.New("无法确认 sing-box 目标线路")
	}
	dir := s.Paths.BrowserDir(sb.ID)
	cfgPath := filepath.Join(dir, "host-singbox.json")
	if snapshot.ConfigPath != "" && filepath.Clean(snapshot.ConfigPath) != cfgPath {
		return errors.New("sing-box 配置不属于当前沙箱")
	}
	res.ConfigPath = cfgPath
	ports, err := s.Paths.LookupPorts(sb.ID)
	if err != nil || ports.ClashAPI <= 0 || ports.BrowserSocks <= 0 || ports.VMSocks <= 0 {
		return errors.New("读取 sing-box 端口失败")
	}
	pidPath := proxyPIDPath(dir)
	rec, err := readProxyPIDRecord(pidPath)
	if err != nil || rec == nil || rec.Role != proxyRoleSingbox || rec.SandboxID != sb.ID || rec.Generation != proxyGeneration(sb) || filepath.Clean(rec.ConfigPath) != cfgPath {
		return errors.New("无法确认 sing-box 进程归属，不能把配置文件存在当作运行态已恢复")
	}
	if state, _ := proxyClassifyPIDBasic(rec, pidPath); state != proxyStateOwn || !proxyPortOwnersMatch(rec.PID, ports.BrowserSocks, ports.VMSocks, ports.ClashAPI) {
		return errors.New("sing-box 进程或端口归属未确认")
	}
	res.ProcessOwned = true
	data, err := os.ReadFile(cfgPath)
	if err != nil {
		return errors.New("无法回读 sing-box 运行配置")
	}
	sum := sha256.Sum256(data)
	res.ConfigSHA256 = hex.EncodeToString(sum[:])
	if rec.ConfigSHA256 != res.ConfigSHA256 {
		return errors.New("sing-box 启动配置已变更或版本过旧，请重新启动沙箱代理")
	}
	var cfg singboxConfig
	if json.Unmarshal(data, &cfg) != nil {
		return errors.New("解析 sing-box 配置失败")
	}
	if cfg.Route.Final != "proxy-out" || cfg.Experimental.ClashAPI.ExternalController != fmt.Sprintf("127.0.0.1:%d", ports.ClashAPI) || cfg.Experimental.ClashAPI.Secret != clashSecret(sb) {
		return errors.New("sing-box 默认出口或控制接口与沙箱不匹配")
	}
	res.EffectiveOutbound = cfg.Route.Final
	var selected map[string]any
	for _, ob := range cfg.Outbounds {
		if ob["tag"] == cfg.Route.Final {
			if selected != nil {
				return errors.New("sing-box 默认出口标识重复")
			}
			selected = ob
		}
	}
	if selected == nil {
		return errors.New("sing-box 默认出口缺失")
	}
	res.SelectedOutbound = cfg.Route.Final
	var expected map[string]any
	if json.Unmarshal([]byte(eg.ProxyConfigJSON), &expected) != nil || len(expected) == 0 {
		return errors.New("线路配置无效")
	}
	res.ExpectedServer = asString(expected["server"])
	if isVLESSLink(eg.NodeLink) {
		port, ok := selected["server_port"].(float64)
		if !ok || port < 1 || port > 65535 || port != float64(int(port)) || !verifyRelayAt(dir, sb, eg, 1, int(port), true) {
			return errors.New("Xray 转发进程、入口端口或配置与所选 VLESS 线路不匹配")
		}
		expected = map[string]any{"type": "socks", "server": "127.0.0.1", "server_port": port, "version": "5"}
	}
	expected["tag"] = cfg.Route.Final
	if !reflect.DeepEqual(selected, expected) {
		return errors.New("sing-box 实际出口与所选线路不一致")
	}
	if v, ok := proxyControlVersion(ports, clashSecret(sb)); !ok || !isSingboxVersion(v) {
		return errors.New("sing-box 控制面无响应或内核不匹配")
	}
	res.ControlResponding = true
	res.Verified = true
	return nil
}

// verifySingboxCandidateBeforeCommit validates the just-started candidate
// sing-box process against the exact egress being switched to: rendered config
// hash/outbound protocol/server/port, PID ownership and control-plane version.
// It is called after the candidate kernel is started and before the active
// line is CAS-committed, so a failed candidate never leaves a committed
// selection that the running process does not serve.
func (s *Service) verifySingboxCandidateBeforeCommit(sb *Sandbox, eg *Egress) error {
	if sb == nil || eg == nil {
		return errors.New("候选内核校验缺少沙箱或出口")
	}
	snap := s.proxySnapshot(sb, eg.ID)
	snap.ExpectedEgress = eg
	res := &ProxyMaterialization{}
	return s.verifySingboxRuntime(snap, res)
}

func asString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case fmt.Stringer:
		return x.String()
	default:
		return ""
	}
}
