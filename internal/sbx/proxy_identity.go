package sbx

// proxy_identity.go 是 P0-04 的代理进程身份持久化与四态判定（Own/Other/
// Unknown/Exited）。
//
// 历史上 PID 文件只写一个整数，stopProxyPID 仅在 exe 查询非空时才比对名称，
// 查询为空（权限不足/WMI 失败/进程已退出的竞态）时会继续 taskkill，PID 被
// 复用或查询失败时可能误杀另一个沙箱的同名代理。现在：
//
//   - PID 文件升级为结构化 JSON（version=2），同时兼容旧的纯数字与 key=value；
//   - 记录 sandboxID、runtime generation、pid、进程创建时间(ms)、完整 exe、
//     配置路径、role；
//   - 判定结合“进程是否存在 / 创建时间 / 完整 exe / 配置路径命令行”，任何
//     必需查询失败都是 Unknown，绝不当成 Exited 或 Other 静默清理或终止；
//   - 只有 Own 才终止，且确认同一进程退出后才删除记录；Exited 可清记录；
//     Other（PID 复用/镜像或配置不符）只清过期记录、不杀当前进程；Unknown
//     拒绝终止并保留文件与诊断。
//
// runtime generation 说明：当前 Sandbox 没有独立的 RuntimeGeneration 字段
// （规划在 0.3.0 的 runtime_generations 表），这里用稳定的沙箱 ID + 创建时间
// 作为代次判别值；进程级唯一性由 PID + Windows FILETIME 创建时间 + 完整 exe
// + 配置路径共同保证。

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	proxyRecordVersion = 2

	proxyRoleSingbox = "singbox"
	proxyRoleClash   = "clash"
	proxyRoleXray    = "xray"

	// 四态。
	proxyStateOwn     = "own"
	proxyStateOther   = "other"
	proxyStateUnknown = "unknown"
	proxyStateExited  = "exited"

	// proxyCreationToleranceMS 是记录的 FILETIME 与实时查询之间允许的时钟/
	// 调度偏差。同一进程的创建时间是确定性的，正常应为 0；留 2s 余量。
	proxyCreationToleranceMS int64 = 2000

	// proxyExitWaitTimeout 是 taskkill 后轮询确认“同一进程退出”的最长时间。
	proxyExitWaitTimeout = 5 * time.Second
)

// ErrProxyIdentityUnknown 表示 PID 记录存在但当前进程身份无法确认（查询失败、
// 信息缺失、记录损坏等）。调用方必须保留 PID 文件并拒绝终止。
var ErrProxyIdentityUnknown = errors.New("无法确认代理进程身份")

// ProxyPIDRecord 是 host-*.pid 文件的结构化内容。JSON 字段全部可选（除 pid），
// 旧版本没有的字段解码为零值，仍可被识别。
type ProxyPIDRecord struct {
	Version            int    `json:"version,omitempty"`
	SandboxID          string `json:"sandbox_id,omitempty"`
	Generation         string `json:"generation,omitempty"`
	PID                int    `json:"pid"`
	ProcessCreatedAtMS int64  `json:"process_created_at_ms,omitempty"`
	ExePath            string `json:"exe_path,omitempty"`
	ConfigPath         string `json:"config_path,omitempty"`
	ConfigSHA256       string `json:"config_sha256,omitempty"`
	Role               string `json:"role,omitempty"`
	StartedAt          string `json:"started_at,omitempty"`
}

// proxyProcessProbe 是一次进程身份查询的原始结果。Exists=false 仅在能明确
// 判定进程不存在时成立；打开失败（如 Access Denied）时 Exists=true 且
// OpenErr 非空，调用方必须按 Unknown 处理。
type proxyProcessProbe struct {
	Exists      bool
	Alive       bool
	OpenErr     error
	ExePath     string
	ExeOK       bool
	CreatedAtMS int64
	CreatedOK   bool
}

// proxyProbeProcess / proxyProbeCommandLine 是平台实现与测试接缝。
var (
	proxyProbeProcess     = probeProxyProcess
	proxyProbeCommandLine = probeProxyCommandLine
	proxyKillProcess      = killPID
)

// proxyGeneration 返回当前可用的 runtime generation 判别值。独立的
// RuntimeGeneration 尚未落地（见报告“仍存限制”），这里用沙箱稳定 ID 与创建
// 时间组合；沙箱创建时间在重建/克隆场景的语义变化由后续 generation 表解决。
func proxyGeneration(sb *Sandbox) string {
	if sb == nil {
		return ""
	}
	return sb.ID + "@" + sb.CreatedAt
}

// proxyRoleFromPath 按 PID 文件名推断代理角色。
func proxyRoleFromPath(pidPath string) string {
	base := strings.ToLower(filepath.Base(pidPath))
	switch {
	case strings.HasPrefix(base, "host-singbox"):
		return proxyRoleSingbox
	case strings.HasPrefix(base, "host-clash"), strings.HasPrefix(base, "host-mihomo"):
		return proxyRoleClash
	case strings.HasPrefix(base, "host-xray"):
		return proxyRoleXray
	}
	return ""
}

// proxyExeFragment 返回角色对应的可执行文件名归一化片段（mihomo 用于 clash）。
func proxyExeFragment(role, pidPath string) string {
	switch role {
	case proxyRoleSingbox:
		return "singbox"
	case proxyRoleClash:
		return "mihomo"
	case proxyRoleXray:
		return "xray"
	}
	return proxyPIDExpected(pidPath)
}

// normalizedExeBase 去掉文件名中的 -/_ 并小写，使 sing-box.exe -> singbox。
func normalizedExeBase(exe string) string {
	return strings.NewReplacer("-", "", "_", "").Replace(strings.ToLower(filepath.Base(exe)))
}

func proxyExeMatches(liveExe, fragment string) bool {
	if fragment == "" {
		return true // 没有角色约束（未知文件名）时不做名称否决
	}
	return strings.Contains(normalizedExeBase(liveExe), fragment)
}

// sameExecutableFile 判断记录的完整 exe 路径与实时镜像是否为同一文件。
// 优先规范化字符串比较，失败再用 os.SameFile（兼容 8.3 短路径/符号链接/大小写）。
// 记录未写 ExePath（旧版/key=value 缺字段）时不做完整路径否决，交给名称片段。
func sameExecutableFile(recorded, live string) bool {
	if strings.TrimSpace(recorded) == "" || strings.TrimSpace(live) == "" {
		return true
	}
	a := strings.ToLower(filepath.ToSlash(filepath.Clean(recorded)))
	b := strings.ToLower(filepath.ToSlash(filepath.Clean(live)))
	if a == b {
		return true
	}
	fiA, errA := os.Stat(recorded)
	fiB, errB := os.Stat(live)
	if errA == nil && errB == nil && os.SameFile(fiA, fiB) {
		return true
	}
	return false
}

// proxyConfigMatches 判断实时命令行是否携带记录的配置路径。完整路径与配置
// 文件名任一命中即可（命令行可能使用相对/短路径或带引号）。
func proxyConfigMatches(cmdLine, configPath string) bool {
	cfg := strings.TrimSpace(configPath)
	if cfg == "" {
		return true
	}
	normCfg := strings.ToLower(filepath.ToSlash(filepath.Clean(cfg)))
	normCmd := strings.ToLower(filepath.ToSlash(strings.ReplaceAll(cmdLine, `"`, "")))
	if normCfg != "." && strings.Contains(normCmd, normCfg) {
		return true
	}
	base := strings.ToLower(filepath.Base(normCfg))
	if base != "" && base != "." && strings.Contains(normCmd, base) {
		return true
	}
	return false
}

// readProxyPIDRecord 读取并解析 PID 文件。
//   - 文件不存在或为空：返回 (nil, nil)，表示“没有记录”；
//   - JSON / key=value / 旧纯数字：返回结构化记录；
//   - 非空但无法解析或没有有效 pid：返回错误（调用方按 Unknown 保留文件）。
func readProxyPIDRecord(pidPath string) (*ProxyPIDRecord, error) {
	data, err := os.ReadFile(pidPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	text := strings.TrimSpace(string(data))
	if text == "" {
		return nil, nil
	}

	if strings.HasPrefix(text, "{") {
		var rec ProxyPIDRecord
		if err := json.Unmarshal([]byte(text), &rec); err != nil {
			return nil, fmt.Errorf("%w: %s: %v", ErrProxyIdentityUnknown, pidPath, err)
		}
		if rec.PID <= 0 {
			return nil, fmt.Errorf("%w: %s: 缺少有效 pid", ErrProxyIdentityUnknown, pidPath)
		}
		if rec.Role == "" {
			rec.Role = proxyRoleFromPath(pidPath)
		}
		if rec.Version == 0 {
			rec.Version = 1
		}
		return &rec, nil
	}

	// 旧版纯数字 PID（可能带尾部空白/换行）。
	if !strings.Contains(text, "=") {
		if pid, err := strconv.Atoi(text); err == nil && pid > 0 {
			return &ProxyPIDRecord{Version: 1, PID: pid, Role: proxyRoleFromPath(pidPath)}, nil
		}
	}

	// 兼容 key=value 多行格式。
	rec := &ProxyPIDRecord{Version: 1, Role: proxyRoleFromPath(pidPath)}
	parsedAny := false
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:eq]))
		val := strings.Trim(strings.TrimSpace(line[eq+1:]), `"'`)
		parsedAny = true
		switch key {
		case "pid":
			if n, err := strconv.Atoi(val); err == nil {
				rec.PID = n
			}
		case "process_created_at_ms", "created_at_ms", "created_ms", "created":
			if n, err := strconv.ParseInt(val, 10, 64); err == nil {
				rec.ProcessCreatedAtMS = n
			}
		case "exe_path", "exe", "executable", "image":
			rec.ExePath = val
		case "config_path", "config", "cfg":
			rec.ConfigPath = val
		case "role", "kind":
			rec.Role = val
		case "sandbox_id", "sandbox":
			rec.SandboxID = val
		case "generation", "runtime_generation", "gen":
			rec.Generation = val
		case "started_at", "started":
			rec.StartedAt = val
		}
	}
	if !parsedAny || rec.PID <= 0 {
		return nil, fmt.Errorf("%w: %s: 无法解析 PID 文件内容", ErrProxyIdentityUnknown, pidPath)
	}
	return rec, nil
}

// writeProxyPIDRecordAtomic 原子写入结构化 PID 记录（同目录临时文件 + rename），
// 权限 0600。
func writeProxyPIDRecordAtomic(pidPath string, rec *ProxyPIDRecord) error {
	if rec == nil || rec.PID <= 0 {
		return errors.New("sbx: 拒绝写入无效的代理 PID 记录")
	}
	if err := os.MkdirAll(filepath.Dir(pidPath), 0o755); err != nil {
		return err
	}
	if rec.Version == 0 {
		rec.Version = proxyRecordVersion
	}
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp := pidPath + ".tmp-" + randomHex(6)
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, pidPath)
}

// classifyProxyPID 完整四态判定（含配置路径/命令行匹配）。
func classifyProxyPID(rec *ProxyPIDRecord, pidPath string) (state, reason string) {
	return classifyProxyPIDEx(rec, pidPath, true)
}

// classifyProxyPIDBasic 只做存在性/创建时间/exe 匹配，不查询命令行（健康检查等
// 高频路径使用）。
func classifyProxyPIDBasic(rec *ProxyPIDRecord, pidPath string) (state, reason string) {
	return classifyProxyPIDEx(rec, pidPath, false)
}

func classifyProxyPIDEx(rec *ProxyPIDRecord, pidPath string, checkConfig bool) (state, reason string) {
	if rec == nil || rec.PID <= 0 {
		return proxyStateUnknown, "PID 记录无效或缺失"
	}

	p := proxyProbeProcess(rec.PID)
	if !p.Exists {
		// 只有明确的“进程不存在”（OpenProcess 返回无效参数/退出码非活跃）才是
		// Exited；访问拒绝等错误以 Exists=true+OpenErr 返回，走 Unknown。
		return proxyStateExited, "进程已不存在"
	}
	if p.OpenErr != nil {
		return proxyStateUnknown, "无法打开进程：" + p.OpenErr.Error()
	}
	if !p.Alive {
		return proxyStateExited, "进程已退出"
	}

	// 记录了创建时间时必须匹配；查询失败/为空一律 Unknown（不能据此判复用或退出）。
	if rec.ProcessCreatedAtMS > 0 {
		if !p.CreatedOK {
			return proxyStateUnknown, "无法读取进程创建时间（权限不足或查询失败）"
		}
		diff := p.CreatedAtMS - rec.ProcessCreatedAtMS
		if diff < 0 {
			diff = -diff
		}
		if diff > proxyCreationToleranceMS {
			return proxyStateOther, fmt.Sprintf("PID 已被复用：记录创建时间 %d，当前进程创建时间 %d",
				rec.ProcessCreatedAtMS, p.CreatedAtMS)
		}
	}

	fragment := proxyExeFragment(rec.Role, pidPath)
	if fragment != "" || strings.TrimSpace(rec.ExePath) != "" {
		if !p.ExeOK || strings.TrimSpace(p.ExePath) == "" {
			return proxyStateUnknown, "无法读取完整可执行路径（权限不足或查询为空）"
		}
		// 结构化记录了完整 exe 路径时，必须是同一个镜像文件。
		if strings.TrimSpace(rec.ExePath) != "" && !sameExecutableFile(rec.ExePath, p.ExePath) {
			return proxyStateOther, fmt.Sprintf("可执行路径不一致：记录 %q，实际 %q", rec.ExePath, p.ExePath)
		}
		if fragment != "" && !proxyExeMatches(p.ExePath, fragment) {
			return proxyStateOther, fmt.Sprintf("可执行文件不匹配：期望含 %q，实际 %q", fragment, p.ExePath)
		}
	}

	if checkConfig && strings.TrimSpace(rec.ConfigPath) != "" {
		cmd, supported, err := proxyProbeCommandLine(rec.PID)
		if supported {
			if err != nil {
				return proxyStateUnknown, "无法读取进程命令行：" + err.Error()
			}
			if strings.TrimSpace(cmd) == "" {
				return proxyStateUnknown, "进程命令行查询为空（权限不足或被保护进程）"
			}
			if !proxyConfigMatches(cmd, rec.ConfigPath) {
				// 正向不符：PID/镜像/创建时间都对，但命令行指向另一份配置，
				// 属于另一个实例的过期记录；只清记录，不杀当前进程。
				return proxyStateOther, fmt.Sprintf("命令行未携带记录的配置路径 %q", rec.ConfigPath)
			}
		}
		// 平台不支持命令行查询时跳过该可选校验（非 Windows 回退）。
	}

	return proxyStateOwn, "PID、创建时间、可执行路径与配置均匹配"
}

// waitProxyPIDExited 在终止后轮询确认“同一 PID 对应的进程”确实退出。查询
// 失败/权限不足不算退出，超时返回 false 且调用方必须保留记录。
func waitProxyPIDExited(rec *ProxyPIDRecord) bool {
	deadline := time.Now().Add(proxyExitWaitTimeout)
	for {
		p := proxyProbeProcess(rec.PID)
		if !p.Exists {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// ensureProxyPIDWritable 是启动前的 PID 文件占用检查：
//   - Own：已有匹配代理在跑，拒绝覆盖/重复启动；
//   - Unknown：身份无法确认，拒绝覆盖活文件并给出人工处理提示；
//   - Exited/Other：过期或复用记录，安全清除后允许写入。
func ensureProxyPIDWritable(pidPath string) error {
	rec, err := readProxyPIDRecord(pidPath)
	if err != nil {
		return fmt.Errorf("sbx: 启动被阻止：%v；请人工核对并处理 PID 文件 %s 后重试", err, pidPath)
	}
	if rec == nil {
		return nil
	}
	state, reason := classifyProxyPID(rec, pidPath)
	switch state {
	case proxyStateOwn:
		return fmt.Errorf("sbx: 已有身份匹配的代理进程在运行（PID %d，配置 %s），不覆盖 PID 文件；如需重启请先停止",
			rec.PID, rec.ConfigPath)
	case proxyStateUnknown:
		return fmt.Errorf("sbx: 启动被阻止：%s 存在身份无法确认的 PID 记录（%s），为避免覆盖可能仍在运行的代理未继续；"+
			"请人工核对任务管理器中的 PID/路径，确认后删除该文件再启动", pidPath, reason)
	case proxyStateExited, proxyStateOther:
		_ = os.Remove(pidPath)
		return nil
	}
	return nil
}

// stopProxyPID 按严格四态语义停止单个 PID 文件对应的代理。
func stopProxyPID(pidPath string) error {
	return stopProxyPIDIfMatches(pidPath, nil)
}

// A line switch may only stop the specific instance it observed. In
// particular, another valid owner of the same sandbox is not that instance.
func stopProxyPIDIfMatches(pidPath string, expected *ProxyPIDRecord) error {
	rec, err := readProxyPIDRecord(pidPath)
	if err != nil {
		// 损坏/无法解析：不删文件、不杀进程。
		return fmt.Errorf("%w：%v；PID 文件已保留：%s", ErrProxyIdentityUnknown, err, pidPath)
	}
	if expected != nil && (rec == nil || *rec != *expected) {
		return ErrProxyIdentityUnknown
	}
	if rec == nil {
		return nil // 从未启动或已清理
	}

	state, reason := classifyProxyPID(rec, pidPath)
	if expected != nil && state != proxyStateOwn {
		return ErrProxyIdentityUnknown
	}
	switch state {
	case proxyStateExited:
		// 确认进程不存在：可以清过期记录。
		_ = os.Remove(pidPath)
		return nil
	case proxyStateOther:
		// PID 被复用、镜像/配置不符：当前进程不是本记录的代理，只清记录，
		// 绝不 taskkill。
		_ = os.Remove(pidPath)
		return nil
	case proxyStateUnknown:
		return &proxyIdentityUnknownError{pidPath: pidPath, rec: rec, reason: reason}
	case proxyStateOwn:
		if killErr := proxyKillProcess(rec.PID); killErr != nil {
			// taskkill 对正在退出的进程可能返回“找不到进程”；下面以身份查询
			// 确认真实状态，而不是仅凭 kill 的错误码删记录。
			_ = killErr
		}
		if !waitProxyPIDExited(rec) {
			return fmt.Errorf("sbx: 已请求结束代理进程 PID %d，但未能确认其退出，PID 记录保留在 %s；"+
				"请检查进程是否仍在运行，或手动结束该进程后删除记录", rec.PID, pidPath)
		}
		if expected != nil {
			latest, err := readProxyPIDRecord(pidPath)
			if err != nil || latest == nil || *latest != *expected {
				return ErrProxyIdentityUnknown
			}
		}
		if err := os.Remove(pidPath); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("sbx: 代理进程已退出，但删除 PID 记录失败：%w（文件 %s）", err, pidPath)
		}
		return nil
	}
	return fmt.Errorf("sbx: 代理 PID 身份状态异常（%s），未终止进程：%s", state, pidPath)
}

// proxyIdentityUnknownError 携带保留的记录与人工处理提示。
type proxyIdentityUnknownError struct {
	pidPath string
	rec     *ProxyPIDRecord
	reason  string
}

func (e *proxyIdentityUnknownError) Error() string {
	pid, exe, cfg, sandbox := 0, "", "", ""
	if e.rec != nil {
		pid = e.rec.PID
		exe = e.rec.ExePath
		cfg = e.rec.ConfigPath
		sandbox = e.rec.SandboxID
	}
	return fmt.Sprintf("sbx: 拒绝终止代理进程：PID 身份无法确认（%s；sandbox=%s pid=%d exe=%q config=%q；记录文件 %s）。"+
		"未结束任何进程、未删除或覆盖 PID 记录。请人工在任务管理器/命令行中核对该 PID 的可执行路径与配置，"+
		"确认是残留记录后手动删除 %s；若进程仍在运行，请先手动结束对应代理。",
		e.reason, sandbox, pid, exe, cfg, e.pidPath, e.pidPath)
}

func (e *proxyIdentityUnknownError) Unwrap() error { return ErrProxyIdentityUnknown }

// stopProxyPIDFiles 逐个停止并聚合错误；Unknown 文件保留，其他文件继续处理。
func stopProxyPIDFiles(paths []string) error {
	sort.Strings(paths)
	var errs []error
	for _, p := range paths {
		if err := stopProxyPID(p); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
