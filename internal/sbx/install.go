package sbx

// 首次安装通过 Windows 自带的 WSL 安装程序启用组件，用户手动确认 UAC。
// 需要重启时只提示，重启后再次打开程序自动检测。安装组件使用固定版本的
// Lee 镜像和内置 SHA-256。自定义来源和本地导入继续独立处理。

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf16"

	"github.com/leevir7777/Lee-sandbox/internal/hostproxy"
	"github.com/leevir7777/Lee-sandbox/internal/wsl2"
)

const (
	RootfsCDNLatest     = "https://168.931200.xyz:9887/v1/rootfs/f10e889a5a43/linux-amd64.tar.gz"
	rootfsReleaseSHA256 = "f10e889a5a4302d277df9f864677a44d509e36aca1c604e272af07075fe0cb68"
	// Previous URLs identify pre-upgrade cache paths only. Never use them for fallback.
	previousRootfsURL = "https://cdn.until.run/code-sandbox/latest/code-sandbox-rootfs-linux-amd64.tar.gz"
	WSLReleaseAPI     = "https://api.github.com/repos/microsoft/WSL/releases/latest"

	BrowserEngineVersion = "148.0.7778.215"
	BrowserEngineZipName = "ungoogled-chromium_148.0.7778.215-1.1_windows_x64.zip"
	BrowserEngineURL     = "https://168.931200.xyz:9887/v1/chromium/148.0.7778.215-1.1/windows-x64.zip"
	browserReleaseSHA256 = "2962deb9f54ddab48391d5ccf5e7ea9d99380e0abfd73740abaccfb78612e2c8"
	previousBrowserURL   = "https://github.com/ungoogled-software/ungoogled-chromium-windows/releases/download/148.0.7778.215-1.1/ungoogled-chromium_148.0.7778.215-1.1_windows_x64.zip"

	// setupStateFile 记在数据目录里，标记「WSL 安装已发起、等待用户手动重启」。
	setupStateFile = "setup-state.json"
)

// WSLInfo 描述本机 WSL2 的可用状态。Installed 表示 wsl.exe --version
// 能跑通；Usable 表示运行时真的能用（已过重启、--status 正常）。
// Unknown 表示探测本身失败或结果不确定（超时、进程被杀死、输出无法
// 判定等），与“确定未安装/未启用”区分：Unknown 时调用方不得宣称 Usable，
// 也不应把它直接归因为“上次安装中断”而清除重启标记。
type WSLInfo struct {
	Installed bool   `json:"installed"`
	Usable    bool   `json:"usable"`
	Unknown   bool   `json:"unknown,omitempty"`
	Version   string `json:"version"`
	Message   string `json:"message"`
}

// SetupState 是跨重启保留的安装状态。WSLPhase 取值：
// ""（未开始）/ installing（进行中）/ restart_pending（等待手动重启）/
// failed（失败，WSLLastError 说明原因）。
type SetupState struct {
	WSLInstallStarted bool      `json:"wsl_install_started,omitempty"`
	RestartRequired   bool      `json:"restart_required,omitempty"`
	WSLPhase          string    `json:"wsl_phase,omitempty"`
	WSLLastError      string    `json:"wsl_last_error,omitempty"`
	WSLVersion        string    `json:"wsl_version,omitempty"`
	UpdatedAt         time.Time `json:"updated_at"`
}

// EnvStatus 是 GET /api/setup/environment 的返回：WSL 状态、待重启标记、
// 四个运行时文件的状态，以及是否全部就绪。
type EnvStatus struct {
	WSL            WSLInfo     `json:"wsl"`
	RestartPending bool        `json:"restart_pending"`
	WSLPhase       string      `json:"wsl_phase,omitempty"`
	WSLLastError   string      `json:"wsl_last_error,omitempty"`
	Elevated       bool        `json:"elevated"`
	Ready          bool        `json:"ready"`
	Setup          SetupStatus `json:"setup"`
	RootfsURL      string      `json:"rootfs_url"`
	EngineURL      string      `json:"engine_url"`
	EngineVersion  string      `json:"engine_version"`
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func setupStatePath(p Paths) string { return filepath.Join(p.Local, setupStateFile) }

func loadSetupState(p Paths) SetupState {
	var st SetupState
	if data, err := os.ReadFile(setupStatePath(p)); err == nil {
		_ = json.Unmarshal(data, &st)
	}
	return st
}

func saveSetupState(p Paths, st SetupState) {
	st.UpdatedAt = time.Now()
	_ = os.MkdirAll(p.Local, 0o755)
	if data, err := json.MarshalIndent(st, "", "  "); err == nil {
		_ = os.WriteFile(setupStatePath(p), data, 0o644)
	}
}

// decodeConsoleOutput 把 wsl.exe 等控制台输出解成 UTF-8：带大量 NUL 的按
// UTF-16LE 解，其余按 UTF-8 解。
func decodeConsoleOutput(b []byte) string {
	if len(b) >= 2 && (b[0] == 0xff && b[1] == 0xfe) {
		return string(utf16.Decode(bytesToUint16(b[2:])))
	}
	zeros := 0
	for i := 0; i < len(b) && i < 200; i++ {
		if b[i] == 0 {
			zeros++
		}
	}
	if len(b) > 4 && zeros > len(b)/8 {
		return string(utf16.Decode(bytesToUint16(b)))
	}
	return strings.TrimPrefix(string(b), "\xef\xbb\xbf")
}

func bytesToUint16(b []byte) []uint16 {
	n := len(b) / 2
	out := make([]uint16, n)
	for i := 0; i < n; i++ {
		out[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
	}
	return out
}

var wslVersionRe = regexp.MustCompile(`(\d+\.\d+\.\d+(?:\.\d+)?)`)

// DetectWSL 运行 wsl.exe --version 判断 WSL2 是否已经安装。
func DetectWSL() WSLInfo {
	if usesLima {
		return limaInstalled()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	// Use the same trusted System32 binary and console-free creation path
	// as guest commands, including when invoked by a GUI without a console.
	cmd, err := wsl2.NewCommandContext(ctx, "--version")
	if err != nil {
		return WSLInfo{Message: "无法使用系统目录中的 wsl.exe，请检查 WSL 安装"}
	}
	out, err := cmd.CombinedOutput()
	text := strings.TrimSpace(decodeConsoleOutput(out))
	if err == nil {
		info := WSLInfo{Installed: true, Message: firstLines(text, 3)}
		if m := wslVersionRe.FindStringSubmatch(text); len(m) > 1 {
			info.Version = m[1]
		}
		return info
	}
	if text == "" {
		text = err.Error()
	}
	info := WSLInfo{Installed: false, Message: firstLines(text, 3)}
	// 明确的“未安装/未启用/不支持”输出属于确定的未就绪；超时、进程被杀、
	// 输出无法解析等模糊错误标 Unknown，避免把临时探测失败误判成安装中断。
	low := strings.ToLower(info.Message)
	definiteNotInstalled := strings.Contains(low, "not installed") ||
		strings.Contains(low, "is not enabled") ||
		strings.Contains(low, "未安装") ||
		strings.Contains(low, "未启用") ||
		strings.Contains(low, "不支持")
	if !definiteNotInstalled {
		info.Unknown = true
	}
	return info
}

// wslStatusOK 用 `wsl --status` 做运行期探针：安装包装好但系统组件还没
// 随重启生效时，--version 能跑但 --status 会报错。
func wslStatusOK() bool {
	if usesLima {
		return limaInstalled().Usable
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd, err := wsl2.NewCommandContext(ctx, "--status")
	if err != nil {
		return false
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return false
	}
	low := strings.ToLower(decodeConsoleOutput(out))
	for _, bad := range []string{"not installed", "is not enabled", "未安装", "未启用", "不支持"} {
		if strings.Contains(low, bad) {
			return false
		}
	}
	return true
}

// systemRebootPending 判断 Windows 是否有「等待重启才生效」的系统变更
// （CBS / Windows Update）。dism 以 3010 启用可选功能后这里会为 true。
func systemRebootPending() bool {
	return machineKeyExists(`SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending`) ||
		machineKeyExists(`SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired`)
}

// wslRuntimeReady 表示 WSL2 现在就能真正跑发行版：版本命令成功、--status
// 正常，且系统没有挂起的重启。只看 --version 会在「装完还没重启」时误判。
func wslRuntimeReady() bool {
	return wslRuntimeReadyObs(defaultWSLObserver{})
}

// wslRuntimeReadyObs 是 wslRuntimeReady 的可注入版本，供安装流程与测试复用。
func wslRuntimeReadyObs(obs WSLObserver) bool {
	d := obs.Detect()
	return !d.Unknown && d.Installed && obs.StatusOK() && !obs.RebootPending()
}

// WSLObserver 抽象 CheckEnv / VerifyWSLAfterRestart 对本机 WSL 运行时的观察
// 依赖：wsl.exe --version、wsl --status、系统重启挂起注册表查询。生产默认
// 实现调用真实命令；单元测试可注入确定性假实现，使环境判定不依赖宿主是否
// 安装 WSL、是否等待重启。
//
// 并发约定：每次 CheckEnv/VerifyWSLAfterRestart 调用使用独立的 observer
// （通过 WithWSLObserver 按调用注入），不使用共享可变包级变量；observer
// 实现自身仍应保证并发安全（例如内部计数加锁）。
type WSLObserver interface {
	// Detect 返回 wsl.exe --version 的探测结果；Unknown 表示探测失败或结果
	// 不确定。
	Detect() WSLInfo
	// StatusOK 报告 wsl --status 是否正常（安装包就位但系统组件未生效时为 false）。
	StatusOK() bool
	// RebootPending 报告 Windows 是否存在等待重启才生效的系统变更。
	RebootPending() bool
}

// defaultWSLObserver 是生产环境的默认观察器：直接调用真实 wsl.exe /
// 注册表探针函数。
type defaultWSLObserver struct{}

func (defaultWSLObserver) Detect() WSLInfo     { return DetectWSL() }
func (defaultWSLObserver) StatusOK() bool      { return wslStatusOK() }
func (defaultWSLObserver) RebootPending() bool { return systemRebootPending() }

// checkEnvConfig 是 CheckEnv/VerifyWSLAfterRestart 的可选依赖配置。
type checkEnvConfig struct {
	obs WSLObserver
}

// CheckEnvOption 配置 CheckEnv/VerifyWSLAfterRestart 的可选行为。
type CheckEnvOption func(*checkEnvConfig)

// WithWSLObserver 注入 WSL 状态观察器（主要用于确定性单元测试）。传入 nil
// 时保留默认生产实现。
func WithWSLObserver(obs WSLObserver) CheckEnvOption {
	return func(c *checkEnvConfig) {
		if obs != nil {
			c.obs = obs
		}
	}
}

func checkEnvConfigFrom(opts []CheckEnvOption) checkEnvConfig {
	cfg := checkEnvConfig{obs: defaultWSLObserver{}}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.obs == nil {
		cfg.obs = defaultWSLObserver{}
	}
	return cfg
}

func firstLines(s string, n int) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	lines := strings.Split(s, "\n")
	if len(lines) > n {
		lines = lines[:n]
	}
	return strings.TrimSpace(strings.Join(lines, " "))
}

// 安装任务互斥：同一时刻只允许一个 WSL 安装 / rootfs 下载 / 引擎下载。
var installLocks = struct {
	sync.Mutex
	m map[string]*sync.Mutex
}{m: map[string]*sync.Mutex{}}

func lockInstall(key string) (func(), error) {
	installLocks.Lock()
	mu := installLocks.m[key]
	if mu == nil {
		mu = &sync.Mutex{}
		installLocks.m[key] = mu
	}
	installLocks.Unlock()
	if !mu.TryLock() {
		return nil, errors.New("该安装任务正在进行中，请等待当前任务完成")
	}
	return mu.Unlock, nil
}

// CheckEnv 汇总当前环境状态。重启标记只在「WSL 真的可用」（版本命令成功、
// --status 正常、且系统没有挂起的重启）时才清除；上次会话发起但没走完的
// 安装也会在这里收尾成 restart_pending 或 failed。
//
// 观察依赖可通过 WithWSLObserver 注入（测试用）；默认使用真实 wsl.exe /
// 注册表探针。
func CheckEnv(p Paths, opts ...CheckEnvOption) EnvStatus {
	cfg := checkEnvConfigFrom(opts)
	return checkEnv(p, cfg.obs)
}

func checkEnv(p Paths, obs WSLObserver) EnvStatus {
	wsl := obs.Detect()
	st := loadSetupState(p)
	changed := false
	statusOK := obs.StatusOK()
	rebootPending := obs.RebootPending()
	// Unknown（探测超时/命令错误/结果不可判定）时绝不假装可用。
	usable := !wsl.Unknown && wsl.Installed && statusOK && !rebootPending

	// 探测结果不确定时不做任何状态迁移：既不清除重启/安装标记，也不把
	// 临时查询失败误判为“上次安装中断”。重启标记保留，等下次探测确认。
	if !wsl.Unknown {
		// 上次会话发起的安装（进程退出 / 重启后再打开）：按当前系统状态收尾。
		if st.WSLInstallStarted || st.WSLPhase == "installing" {
			switch {
			case usable && !st.RestartRequired:
				st = SetupState{WSLVersion: wsl.Version}
			case wsl.Installed:
				st.WSLInstallStarted = false
				st.RestartRequired = true
				st.WSLPhase = "restart_pending"
			default:
				// 确定未安装且上次安装中断：回到可重新发起安装的 fresh/failed
				// 分支，清除“等待重启”标记并给出中断原因。
				st.WSLInstallStarted = false
				st.RestartRequired = false
				st.WSLPhase = "failed"
				st.WSLLastError = "上次 WSL 安装被中断（程序退出或重启），请重新安装"
			}
			changed = true
		}

		// 等待重启后重新打开：确认真的可用了才清标记。
		if st.RestartRequired && usable {
			st = SetupState{WSLVersion: wsl.Version}
			changed = true
		}
	}
	if changed {
		saveSetupState(p, st)
	}

	restartPending := st.RestartRequired || st.WSLPhase == "restart_pending"
	wsl.Usable = usable && !restartPending
	setup := CheckSetup(p)
	env := EnvStatus{
		WSL:            wsl,
		RestartPending: restartPending,
		WSLPhase:       st.WSLPhase,
		WSLLastError:   st.WSLLastError,
		Elevated:       isElevated(),
		Ready:          setup.Ready && wsl.Installed && !restartPending && wsl.Usable,
		Setup:          setup,
		RootfsURL:      envOr("LEE_SANDBOX_ROOTFS_URL", RootfsCDNLatest),
		EngineURL:      envOr("LEE_SANDBOX_ENGINE_URL", BrowserEngineURL),
		EngineVersion:  BrowserEngineVersion,
	}
	if usesLima {
		env.RootfsURL = ""
		env.EngineURL = ""
		env.EngineVersion = ""
	}
	return env
}

// VerifyWSLAfterRestart 是「已完成重启，重新检测」入口：用户在等待重启的
// 状态下手动点了按钮时，清掉重启标记并按当前系统状态重新判定。
// 观察依赖可通过 WithWSLObserver 注入（测试用）。
func VerifyWSLAfterRestart(p Paths, opts ...CheckEnvOption) (EnvStatus, error) {
	cfg := checkEnvConfigFrom(opts)
	obs := cfg.obs
	wsl := obs.Detect()
	if wsl.Unknown {
		// 探测不确定：不动已持久化的重启/安装标记，返回可重试错误。
		return checkEnv(p, obs), errors.New("无法确认 WSL2 状态（探测超时或失败），请稍后重试；重启标记未清除")
	}
	if !wsl.Installed {
		return checkEnv(p, obs), errors.New("WSL2 仍未安装：请重新运行「安装 WSL2」")
	}
	st := loadSetupState(p)
	st.RestartRequired = false
	st.WSLInstallStarted = false
	st.WSLPhase = ""
	st.WSLLastError = ""
	if wsl.Version != "" {
		st.WSLVersion = wsl.Version
	}
	saveSetupState(p, st)
	env := checkEnv(p, obs)
	if !env.WSL.Usable {
		return env, errors.New("系统仍处于待重启状态：请先手动重启 Windows，再重新打开 LeeSandbox")
	}
	return env, nil
}

// InstallWSL invokes the Windows WSL installer on an explicit user request.
// No downloaded script, policy override, boot configuration edit or automatic reboot.
func InstallWSL(ctx context.Context, p Paths, log func(string)) (EnvStatus, error) {
	if usesLima {
		env := CheckEnv(p)
		if !env.WSL.Usable {
			return env, errors.New(env.WSL.Message)
		}
		return env, nil
	}
	if log == nil {
		log = func(string) {}
	}
	unlock, err := lockInstall("wsl")
	if err != nil {
		return CheckEnv(p), err
	}
	defer unlock()

	if info := DetectWSL(); info.Installed {
		if wslRuntimeReady() {
			log("WSL2 已经安装：" + info.Message)
			st := loadSetupState(p)
			if st.RestartRequired || st.WSLPhase != "" || st.WSLInstallStarted {
				st = SetupState{WSLVersion: info.Version}
				saveSetupState(p, st)
			}
			return CheckEnv(p), nil
		}
		// 版本命令能跑但运行时还不可用（通常是在等重启）。
		log("WSL2 安装包已就位，但需要先完成系统重启才能使用：请手动重启 Windows，重启后回到这里点「重新检测」。")
		st := loadSetupState(p)
		st.RestartRequired = true
		st.WSLInstallStarted = false
		st.WSLPhase = "restart_pending"
		saveSetupState(p, st)
		return CheckEnv(p), nil
	}

	if err := ctx.Err(); err != nil {
		return CheckEnv(p), err
	}
	st := loadSetupState(p)
	st.WSLInstallStarted = true
	st.RestartRequired = false
	st.WSLPhase = "installing"
	st.WSLLastError = ""
	saveSetupState(p, st)

	log("启动 Windows 自带的 WSL 安装程序，不安装默认 Linux 发行版。")
	if !isElevated() {
		log("请在 Windows 授权窗口中核对 wsl.exe 并确认安装。")
	}
	// Wait for Windows even if the progress page is closed during setup.
	code, waitErr := startWSLInstaller()
	st = loadSetupState(p)
	finishOK := func(info WSLInfo) (EnvStatus, error) {
		st = SetupState{WSLVersion: info.Version}
		saveSetupState(p, st)
		log("WSL2 安装完成：" + info.Version)
		return CheckEnv(p), nil
	}
	finishRestart := func() (EnvStatus, error) {
		st.RestartRequired = true
		st.WSLInstallStarted = false
		st.WSLPhase = "restart_pending"
		st.WSLLastError = ""
		saveSetupState(p, st)
		log("WSL2 已安装，需要重新启动电脑后生效。请手动重启 Windows，重启后重新打开 LeeSandbox，在设置页点「重新检测」即可继续。")
		return CheckEnv(p), nil
	}
	finishFail := func(msg string) (EnvStatus, error) {
		st.RestartRequired = false
		st.WSLInstallStarted = false
		st.WSLPhase = "failed"
		st.WSLLastError = msg
		saveSetupState(p, st)
		log("WSL2 安装未完成：" + msg)
		return CheckEnv(p), fmt.Errorf("WSL2 安装未完成（退出码 %d）：%s", code, msg)
	}
	if waitErr != nil {
		return finishFail(waitErr.Error())
	}
	switch code {
	case 0:
		info := DetectWSL()
		if info.Installed && wslRuntimeReady() {
			return finishOK(info)
		}
		if info.Installed {
			return finishRestart()
		}
		if systemRebootPending() {
			return finishRestart()
		}
		return finishFail("Windows 报告安装结束，但未检测到 WSL，请检查系统安装日志")
	case 3010:
		return finishRestart()
	}
	msg := fmt.Sprintf("Windows WSL 安装程序以退出码 %d 结束", code)
	return finishFail(msg)
}

// ---------- 通用下载 ----------

func downloadClient() *http.Client {
	return &http.Client{Transport: hostproxy.NewTransport()}
}

func shortHash(s string) string {
	h := fnv.New32a()
	_, _ = h.Write([]byte(s))
	return fmt.Sprintf("%08x", h.Sum32())
}

// requireFreeSpace 在下载前检查磁盘空间，不足时给出明确提示（需要 X GB，
// 当前可用 Y GB）。
func requireFreeSpace(dir string, need uint64, what string) error {
	free, err := freeSpaceBytes(dir)
	if err != nil {
		return nil // 查不到就不拦
	}
	if free < need {
		return fmt.Errorf("磁盘空间不足：%s 需要约 %.1f GB，%s 所在磁盘只剩 %.1f GB，请清理后重试",
			what, float64(need)/(1<<30), dir, float64(free)/(1<<30))
	}
	return nil
}

// downloadFile 把 url 下载到 target，支持断点续传（target.<url哈希>.partial）、
// 最多重试 3 次，并按时间节流汇报进度。成功后原子改名为 target。
// partial 文件名绑定 URL，避免换地址后拿旧字节续传。
func downloadFile(ctx context.Context, client *http.Client, url, target string, log func(string)) error {
	if log == nil {
		log = func(string) {}
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return err
	}
	partial := target + "." + shortHash(url) + ".partial"
	asset, pinned := releaseForURL(url)
	if pinned {
		// Keep the user-selected transport and proxy; fail closed on redirects.
		c := *client
		c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		client = &c
		asset.adoptPartial(ctx, target, partial)
	}
	_ = os.Remove(target + ".partial") // 旧版本遗留
	var lastErr error
	for attempt := 1; attempt <= 3; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		reportSetup(ctx, setupProgress{Phase: "connecting", Attempt: attempt})
		var err error
		resumed := false
		if pinned {
			if st, statErr := os.Lstat(partial); statErr == nil && st.Mode().IsRegular() {
				resumed = st.Size() > 0
			}
		}
		if !resumed || !asset.fullSize(partial) {
			err = downloadOnce(ctx, client, url, partial, log)
		}
		if err == nil && pinned {
			reportSetup(ctx, setupProgress{Phase: "verifying"})
			err = asset.verify(ctx, partial)
			if errors.Is(err, errReleaseDigest) {
				_ = os.Remove(partial + ".validator.part")
				if removeErr := os.Remove(partial); removeErr != nil {
					return errors.Join(err, removeErr)
				}
				if !resumed {
					return err
				}
			}
		}
		if err == nil {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := os.Rename(partial, target); err != nil {
				return err
			}
			_ = os.Remove(partial + ".validator.part")
			return nil
		}
		lastErr = err
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if attempt < 3 {
			log(fmt.Sprintf("下载中断（%v），正在重试（%d/3）…", safeTransferError(err), attempt+1))
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(attempt) * time.Second):
			}
		}
	}
	return lastErr
}

func safeTransferError(err error) error {
	var pathErr *os.PathError
	var linkErr *os.LinkError
	if errors.As(err, &pathErr) || errors.As(err, &linkErr) {
		return errors.New("无法读写下载文件，请检查目录权限和磁盘空间")
	}
	return err
}

func downloadOnce(ctx context.Context, client *http.Client, url, partial string, log func(string)) error {
	if log == nil {
		log = func(string) {}
	}
	var offset int64
	if st, err := os.Lstat(partial); err == nil {
		if !st.Mode().IsRegular() {
			return errors.New("下载临时文件不是普通文件")
		}
		offset = st.Size()
	} else if !os.IsNotExist(err) {
		return err
	}
	validatorPath := partial + ".validator.part"
	reset := func() error {
		_ = os.Remove(validatorPath)
		if err := os.Remove(partial); err != nil && !os.IsNotExist(err) {
			return err
		}
		return errors.New("续传位置或资源版本不匹配，已清除断点，下一次将完整下载")
	}
	// 给每次尝试加一个「45 秒没有新字节就中止」的看门狗，避免连接半死时
	// 一直挂住（中止后由 downloadFile 的循环断点续传）。
	attemptCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var lastActivity atomic.Int64
	lastActivity.Store(time.Now().UnixNano())
	watchdogDone := make(chan struct{})
	go func() {
		defer close(watchdogDone)
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-attemptCtx.Done():
				return
			case <-ticker.C:
				if time.Since(time.Unix(0, lastActivity.Load())) > 45*time.Second {
					cancel()
					return
				}
			}
		}
	}()
	stalled := func() bool {
		if ctx.Err() != nil {
			return false
		}
		return time.Since(time.Unix(0, lastActivity.Load())) > 45*time.Second
	}

	req, err := http.NewRequestWithContext(attemptCtx, http.MethodGet, url, nil)
	if err != nil {
		return errors.New("下载地址无效")
	}
	req.Header.Set("User-Agent", "LeeSandbox/"+BuildVersion)
	req.Header.Set("Accept-Encoding", "identity")
	var validator string
	if offset > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", offset))
		if info, err := os.Lstat(validatorPath); err == nil {
			if !info.Mode().IsRegular() || info.Size() > 4096 {
				return reset()
			}
			b, err := os.ReadFile(validatorPath)
			if err != nil {
				return err
			}
			validator = string(b)
			if !validDownloadValidator(validator) {
				return reset()
			}
			req.Header.Set("If-Range", validator)
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		if stalled() {
			return errors.New("连接超时（45 秒没有响应）")
		}
		// The original client error may contain a signed download URL.
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return downloadConnectionError(err)
	}
	defer resp.Body.Close()
	lastActivity.Store(time.Now().UnixNano())

	flags := os.O_CREATE | os.O_WRONLY
	tag := resp.Header.Get("ETag")
	if !validDownloadValidator(tag) {
		tag = resp.Header.Get("Last-Modified")
		if !validDownloadValidator(tag) {
			tag = ""
		}
	}
	total := resp.ContentLength
	responseEnd := int64(-1)
	switch resp.StatusCode {
	case http.StatusPartialContent:
		start, end, size, ok := downloadRange(resp.Header.Get("Content-Range"))
		if !ok || start != offset || offset == 0 || (validator != "" && tag != "" && tag != validator) ||
			(resp.ContentLength >= 0 && resp.ContentLength != end-start+1) {
			return reset()
		}
		total = size
		responseEnd = end + 1
		flags |= os.O_APPEND
	case http.StatusOK:
		offset = 0
		flags |= os.O_TRUNC
	case http.StatusRequestedRangeNotSatisfiable:
		// Matching length is not proof that the previous bytes were intact.
		return reset()
	default:
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	if asset, pinned := releaseForURL(url); pinned {
		// Enforce the trusted upper bound even with chunked encoding.
		if total > asset.size {
			return errReleaseDigest
		}
		if responseEnd < 0 {
			responseEnd = asset.size
		}
	}
	f, err := os.OpenFile(partial, flags, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	if offset == 0 {
		_ = os.Remove(validatorPath)
		if tag != "" {
			if err := writeFileAtomic(validatorPath, []byte(tag), 0600); err != nil {
				return err
			}
		}
	}

	buf := make([]byte, 128*1024)
	written := offset
	lastReport := time.Now()
	lastBytes := written
	reportSetup(ctx, setupProgress{Phase: "downloading", Written: written, Total: total})
	report := func(force bool) {
		if !force && time.Since(lastReport) < time.Second {
			return
		}
		if !force && written == lastBytes {
			return
		}
		elapsed := time.Since(lastReport)
		var speed int64
		if elapsed > 0 && written > lastBytes {
			speed = int64(float64(written-lastBytes) / elapsed.Seconds())
		}
		lastReport = time.Now()
		lastBytes = written
		if reportSetup(ctx, setupProgress{Phase: "downloading", Written: written, Total: total, Speed: speed}) && !force {
			return
		}
		if total > 0 {
			pct := float64(written) * 100 / float64(total)
			log(fmt.Sprintf("已下载 %s / %s（%.0f%%）", humanBytes(written), humanBytes(total), pct))
		} else {
			log(fmt.Sprintf("已下载 %s", humanBytes(written)))
		}
	}
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if responseEnd >= 0 && int64(n) > responseEnd-written {
				_ = f.Close()
				return reset()
			}
			lastActivity.Store(time.Now().UnixNano())
			if _, werr := f.Write(buf[:n]); werr != nil {
				return werr
			}
			written += int64(n)
			report(false)
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			if stalled() {
				return errors.New("连接超时（45 秒没有新数据）")
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("下载连接中断，已收到 %s", humanBytes(written))
		}
	}
	report(true)
	if written == 0 || (total >= 0 && written != total) {
		return fmt.Errorf("下载不完整：%s / %s", humanBytes(written), humanBytes(total))
	}
	return f.Close()
}

func validDownloadValidator(tag string) bool {
	if tag == "" || len(tag) > 4096 || strings.ContainsAny(tag, "\r\n\x00") {
		return false
	}
	if len(tag) >= 2 && tag[0] == '"' && tag[len(tag)-1] == '"' {
		return true
	}
	_, err := http.ParseTime(tag)
	return err == nil
}

var downloadRangeRE = regexp.MustCompile(`^bytes ([0-9]+)-([0-9]+)/([0-9]+)$`)

func downloadRange(s string) (start, end, total int64, ok bool) {
	m := downloadRangeRE.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return 0, 0, 0, false
	}
	start, err1 := strconv.ParseInt(m[1], 10, 64)
	end, err2 := strconv.ParseInt(m[2], 10, 64)
	total, err3 := strconv.ParseInt(m[3], 10, 64)
	return start, end, total, err1 == nil && err2 == nil && err3 == nil && start <= end && end < total
}

func parseContentRangeTotal(v string) int64 {
	// 形如 "bytes 100-199/200" 或 "bytes */200"
	if v == "" {
		return -1
	}
	i := strings.LastIndex(v, "/")
	if i < 0 {
		return -1
	}
	n, err := strconv.ParseInt(strings.TrimSpace(v[i+1:]), 10, 64)
	if err != nil {
		return -1
	}
	return n
}

func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for v := n / unit; v >= unit; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), "KMGTPE"[exp])
}

// ---------- rootfs ----------

func checkZipHasExe(path string) error {
	r, err := zip.OpenReader(path)
	if err != nil {
		return fmt.Errorf("不是有效的 zip 压缩包：%w", err)
	}
	defer r.Close()
	for _, f := range r.File {
		if strings.EqualFold(filepath.Base(f.Name), "chrome.exe") {
			return nil
		}
	}
	return errors.New("压缩包里没有 chrome.exe")
}

// DownloadRootfs verifies the complete archive before publishing it to WSL.
func DownloadRootfs(ctx context.Context, p Paths, log func(string)) (EnvStatus, error) {
	client := downloadClient()
	defer client.CloseIdleConnections()
	return downloadRootfsVia(ctx, p, client, log)
}

func downloadRootfsVia(ctx context.Context, p Paths, client *http.Client, log func(string)) (EnvStatus, error) {
	if usesLima {
		return CheckEnv(p), errors.New("macOS 的 Ubuntu 镜像由 Lima 在首次启动时自动获取并校验")
	}
	unlock, err := lockInstall("rootfs")
	if err != nil {
		return CheckEnv(p), err
	}
	defer unlock()
	err = ensureRootfs(ctx, p, client, log)
	return CheckEnv(p), err
}

func partialFiles(target string) []string {
	m, _ := filepath.Glob(target + ".*.partial")
	return m
}

// isXattrPAX reports whether a PAX record carries an extended attribute. WSL 的
// `wsl --import`（bsdtar）在 NTFS 上无法还原这些属性，会直接以
// 「Cannot restore extended attributes on this file system」失败，所以导入前
// 把 SCHILY.xattr.* / LIBARCHIVE.xattr.* 这类记录剥掉（Code Sandbox 也是这么
// 重打包 rootfs 的）。
func isXattrPAX(key string) bool {
	kl := strings.ToLower(key)
	return strings.HasPrefix(kl, "schily.xattr.") || strings.HasPrefix(kl, "libarchive.xattr.")
}

// openTarReader opens src (tar / tar.gz / tgz) as a tar stream and returns a
// cleanup function closing every layer.
func openTarReader(src string) (*tar.Reader, func(), error) {
	f, err := os.Open(src)
	if err != nil {
		return nil, nil, err
	}
	lower := strings.ToLower(src)
	if strings.HasSuffix(lower, ".gz") || strings.HasSuffix(lower, ".tgz") {
		zr, err := gzip.NewReader(f)
		if err != nil {
			f.Close()
			return nil, nil, err
		}
		return tar.NewReader(zr), func() { zr.Close(); f.Close() }, nil
	}
	return tar.NewReader(f), func() { f.Close() }, nil
}

// extractNestedRootfs 识别 Code Sandbox CDN 上的 rootfs 打包层：外层 tar(.gz)
// 里只有 manifest.json 和一个内层 rootfs-linux-amd64.tar（. _ 开头的是
// AppleDouble 垃圾条目）。发现内层 tar 就把它原样取到 tmpDst 并返回 true。
func extractNestedRootfs(ctx context.Context, src, tmpDst string, log func(string)) (bool, error) {
	tr, done, err := openTarReader(src)
	if err != nil {
		return false, err
	}
	defer done()
	for {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		hdr, err := tr.Next()
		if err == io.EOF {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		base := strings.TrimPrefix(hdr.Name, "./")
		if base == "" || hdr.Typeflag == tar.TypeDir || strings.HasPrefix(base, "._") || base == "manifest.json" {
			continue
		}
		if nestedRootfs(hdr) {
			if log != nil {
				log("检测到 rootfs 打包层，取出内层 " + base)
			}
			if err := os.MkdirAll(filepath.Dir(tmpDst), 0o755); err != nil {
				return false, err
			}
			out, err := os.Create(tmpDst)
			if err != nil {
				return false, err
			}
			if _, err := io.Copy(out, &rootfsReader{ctx: ctx, r: tr}); err != nil {
				out.Close()
				_ = os.Remove(tmpDst)
				return false, err
			}
			if err := out.Close(); err != nil {
				_ = os.Remove(tmpDst)
				return false, err
			}
			return true, nil
		}
		// 第一个有意义的条目不是内层 tar：这就是普通的 rootfs tar。
		return false, nil
	}
}

// sanitizeTar 把 src（普通 tar 或 tar.gz）重新打包成可被 wsl --import 导入的
// dst.tar：保留类型、权限、属主、软硬链接与时间，只去掉 xattr PAX 记录。
// 如果 src 是 Code Sandbox 的打包层，会先取出内层 rootfs tar 再处理。
func sanitizeTar(ctx context.Context, src, dst string, log func(string)) error {
	tf, err := os.CreateTemp(filepath.Dir(dst), ".lesbx-unwrap-*.part")
	if err != nil {
		return err
	}
	tmp := tf.Name()
	defer os.Remove(tmp)
	if err := tf.Close(); err != nil {
		return err
	}
	ok, err := extractNestedRootfs(ctx, src, tmp, log)
	if err != nil {
		return err
	}
	if ok {
		src = tmp
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	var r io.Reader = in
	if strings.HasSuffix(strings.ToLower(src), ".gz") || strings.HasSuffix(strings.ToLower(src), ".tgz") {
		zr, err := gzip.NewReader(in)
		if err != nil {
			return err
		}
		defer zr.Close()
		r = zr
	}
	tr := tar.NewReader(r)
	// 输出写到同目录下的唯一临时文件，完成后再原子改名：多个沙箱同时首次
	// 导入时不会互相写坏同一个 .partial。
	out, err := os.CreateTemp(filepath.Dir(dst), ".lesbx-sanitize-*.part")
	if err != nil {
		return err
	}
	partial := out.Name()
	fail := func(err error) error {
		out.Close()
		_ = os.Remove(partial)
		return err
	}
	tw := tar.NewWriter(out)
	var count int64
	lastReport := time.Now()
	for {
		if err := ctx.Err(); err != nil {
			return fail(err)
		}
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fail(err)
		}
		clean := *hdr
		if len(clean.PAXRecords) > 0 {
			rec := make(map[string]string, len(clean.PAXRecords))
			for k, v := range clean.PAXRecords {
				if isXattrPAX(k) {
					continue
				}
				rec[k] = v
			}
			clean.PAXRecords = rec
		}
		clean.Xattrs = nil
		if err := tw.WriteHeader(&clean); err != nil {
			return fail(fmt.Errorf("写入 %s 失败：%w", hdr.Name, err))
		}
		if hdr.Typeflag == tar.TypeReg || hdr.Typeflag == tar.TypeRegA {
			if _, err := io.Copy(tw, &rootfsReader{ctx: ctx, r: tr}); err != nil {
				return fail(fmt.Errorf("复制 %s 失败：%w", hdr.Name, err))
			}
		}
		count++
		if log != nil && time.Since(lastReport) >= 2*time.Second {
			lastReport = time.Now()
			log(fmt.Sprintf("已重打包 %d 个文件", count))
		}
	}
	if err := tw.Close(); err != nil {
		return fail(err)
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(partial)
		return err
	}
	defer os.Remove(partial)
	if err := ctx.Err(); err != nil {
		return err
	}
	return os.Rename(partial, dst)
}

// gunzipFile 把下载的 rootfs(.tar.gz) 解压并重打包为可导入的 dst.tar。
func gunzipFile(ctx context.Context, src, dst string, log func(string)) error {
	if log == nil {
		log = func(string) {}
	}
	log("解压并重打包 rootfs 镜像（去掉 xattr，约 30 秒）…")
	return sanitizeTar(ctx, src, dst, log)
}

// PrepareImportTar 返回一个可交给 wsl --import 的 rootfs tar：如果 rootfs
// 本身带 xattr（WSL 在 NTFS 上无法还原会导入失败）或是 .tar.gz，就先重打包
// 到 rootfs 目录下的 normalized/ 里并缓存，后续新建沙箱直接复用。
func PrepareImportTar(ctx context.Context, p Paths, rootfs string, log func(string)) (string, error) {
	repack, source, err := verifyRootfs(ctx, rootfs, true)
	if err != nil {
		return "", fmt.Errorf("rootfs 校验失败：%w", err)
	}
	if !repack {
		return rootfs, nil
	}
	// A filename and mtime cannot distinguish two releases of the same
	// image. Check both the source identity and the normalized bytes.
	dir := filepath.Join(p.RootfsDir(), "normalized")
	prefix := source + "-"
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if !e.Type().IsRegular() || !strings.HasPrefix(e.Name(), prefix) || !strings.HasSuffix(e.Name(), ".wsl.tar") {
			continue
		}
		path := filepath.Join(dir, e.Name())
		dirty, sum, err := verifyRootfs(ctx, path, true)
		if err == nil && !dirty && e.Name() == prefix+sum+".wsl.tar" {
			return path, nil
		}
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if log != nil {
		log("正在重打包 rootfs 以便 WSL 导入…")
	}
	return publishRootfs(ctx, dir, prefix, ".wsl.tar", rootfs, log)
}

func inspectRootfsTar(path string) (complete, hasXattr bool) {
	repack, _, err := verifyRootfs(context.Background(), path, false)
	return err == nil, repack
}

// rootfsLooksComplete 检查 tar / tar.gz 里是否真的有可启动的 Linux 根文件系统。
func rootfsLooksComplete(path string) bool {
	ok, _ := inspectRootfsTar(path)
	return ok
}

// ---------- 指纹浏览器引擎 ----------

// DownloadBrowserEngine 下载 Code Sandbox 同版本的 ungoogled-chromium（与
// Code Sandbox 客户端里的模板同名），再走 installEngine 解压到
// browser-engines/fingerprint-chromium/<version>/。
func DownloadBrowserEngine(ctx context.Context, p Paths, log func(string)) (EnvStatus, error) {
	client := downloadClient()
	defer client.CloseIdleConnections()
	return downloadBrowserVia(ctx, p, client, log)
}

func downloadBrowserVia(ctx context.Context, p Paths, client *http.Client, log func(string)) (EnvStatus, error) {
	if log == nil {
		log = func(string) {}
	}
	unlock, err := lockInstall("engine")
	if err != nil {
		return CheckEnv(p), err
	}
	defer unlock()
	if engine, err := FindEngine(p); err == nil && checkBrowserLaunchEngine(engine) == nil {
		log("指纹浏览器引擎已就绪：" + engine.Exe)
		return CheckEnv(p), nil
	}
	url := envOr("LEE_SANDBOX_ENGINE_URL", BrowserEngineURL)
	ver := BrowserEngineVersion
	dir := filepath.Join(p.Local, "browser-assets", "fingerprint-chromium", ver)
	if err := requireFreeSpace(dir, 900<<20, "指纹浏览器引擎（下载 190 MB + 解压约 400 MB）"); err != nil {
		return CheckEnv(p), err
	}
	zipPath := browserArchivePath(dir, url)
	if err := checkBrowserArchive(ctx, url, zipPath); err != nil {
		if ctx.Err() != nil {
			return CheckEnv(p), ctx.Err()
		}
		log("下载 Lee Sandbox 独立浏览器内核 " + ver)
		if err := downloadFile(ctx, client, url, zipPath, log); err != nil {
			return CheckEnv(p), fmt.Errorf("下载浏览器引擎失败：%w", err)
		}
		reportSetup(ctx, setupProgress{Phase: "verifying"})
		if err := checkBrowserArchive(ctx, url, zipPath); err != nil {
			_ = os.Remove(zipPath)
			return CheckEnv(p), err
		}
	}
	reportSetup(ctx, setupProgress{Phase: "installing"})
	log("安装指纹浏览器引擎到 browser-engines/fingerprint-chromium/" + ver + " …")
	if err := installBrowserPackage(p, zipPath, ver, url == BrowserEngineURL); err != nil {
		return CheckEnv(p), fmt.Errorf("安装浏览器引擎失败：%w", err)
	}
	log("指纹浏览器引擎安装完成")
	return CheckEnv(p), nil
}
