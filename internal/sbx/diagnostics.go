package sbx

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/wsl2"
)

// DiagComponent is one checked subsystem in the maintenance page.
type DiagComponent struct {
	Name    string `json:"name"`
	Status  string `json:"status"` // ok | warn | error | unknown
	Version string `json:"version,omitempty"`
	Path    string `json:"path,omitempty"`
	Detail  string `json:"detail,omitempty"`
	Fix     string `json:"fix,omitempty"` // repair action key, empty when not needed
}

// DiagnosticsReport is a secret-free snapshot of the installation.
type DiagnosticsReport struct {
	GeneratedAt string          `json:"generated_at"`
	Version     string          `json:"version"`
	OS          string          `json:"os"`
	DataRoot    string          `json:"local_root"`
	ConfigRoot  string          `json:"roaming_root"`
	Components  []DiagComponent `json:"components"`
	Sandboxes   []SandboxView   `json:"sandboxes"`
	Suggestions []string        `json:"suggestions"`
	FixActions  []string        `json:"fix_actions"`
}

func fileSizeOrZero(path string) int64 {
	if fi, err := os.Stat(path); err == nil && !fi.IsDir() {
		return fi.Size()
	}
	return 0
}

// Diagnostics collects key component states without any credentials, node
// links, tokens, or user files.
func (s *Service) Diagnostics(ctx context.Context) DiagnosticsReport {
	rep := DiagnosticsReport{GeneratedAt: now(), Version: BuildVersion, OS: runtime.GOOS + "/" + runtime.GOARCH, DataRoot: s.Paths.Local, ConfigRoot: s.Paths.Roaming, Components: []DiagComponent{}, Sandboxes: []SandboxView{}, Suggestions: []string{}, FixActions: []string{"proxy", "browser", "clean-pids"}}
	if s.Store != nil {
		if list, err := s.List(); err == nil {
			for _, sb := range list {
				rep.Sandboxes = append(rep.Sandboxes, sandboxView(sb))
			}
		}
	}
	// WSL
	wsl := DiagComponent{Name: "WSL2", Status: statusFromBool(wsl2.IsWSLCommand())}
	if wsl.Status == "ok" {
		if out, err := wsl2.RunCommandOutput("--status"); err != nil {
			wsl.Status = "warn"
			wsl.Detail = truncateRunes(strings.TrimSpace(out), 180)
			wsl.Fix = "clean-pids"
		} else {
			wsl.Detail = "wsl.exe 可用"
			if v, err := wsl2.RunCommandOutput("--version"); err == nil {
				wsl.Version = truncateRunes(strings.TrimSpace(v), 120)
			}
		}
	} else {
		wsl.Detail = "未检测到 wsl.exe，请先完成环境安装"
	}
	rep.Components = append(rep.Components, wsl)
	// Rootfs
	if rootfs, err := s.Paths.Rootfs(); err == nil {
		rep.Components = append(rep.Components, DiagComponent{Name: "Rootfs 镜像", Status: "ok", Path: rootfs, Detail: fmt.Sprintf("%.1f MiB", float64(fileSizeOrZero(rootfs))/(1<<20))})
	} else {
		rep.Components = append(rep.Components, DiagComponent{Name: "Rootfs 镜像", Status: "error", Detail: "未找到可用的 rootfs 镜像（环境安装页可下载）", Path: s.Paths.RootfsDir()})
		rep.Suggestions = append(rep.Suggestions, "打开「环境准备」下载 rootfs 镜像")
	}
	// Proxy cores
	for _, item := range []struct {
		name string
		fn   func(Paths) (string, error)
	}{
		{"mihomo 内核", ClashCore},
		{"Xray 内核", XrayCore},
		{"sing-box 内核", ProxyCore},
	} {
		if p, err := item.fn(s.Paths); err == nil {
			rep.Components = append(rep.Components, DiagComponent{Name: item.name, Status: "ok", Path: p, Detail: fmt.Sprintf("%.1f MiB", float64(fileSizeOrZero(p))/(1<<20))})
		} else {
			rep.Components = append(rep.Components, DiagComponent{Name: item.name, Status: "warn", Detail: "未找到可执行文件", Path: s.Paths.HostToolsDir()})
		}
	}
	// Browser engines
	if engines, err := ListEngines(s.Paths); err == nil && len(engines) > 0 {
		names := make([]string, 0, len(engines))
		for _, e := range engines {
			names = append(names, e.Provider+" "+e.Version)
		}
		rep.Components = append(rep.Components, DiagComponent{Name: "指纹浏览器内核", Status: "ok", Path: s.Paths.BrowserEnginesDir(), Detail: strings.Join(names, "；"), Version: engines[0].Version})
	} else {
		rep.Components = append(rep.Components, DiagComponent{Name: "指纹浏览器内核", Status: "warn", Path: s.Paths.BrowserEnginesDir(), Detail: "尚未安装浏览器内核，可在环境准备或内核页下载"})
		rep.Suggestions = append(rep.Suggestions, "在「环境准备」或沙箱「内核」页下载指纹浏览器")
	}
	// Data roots
	rep.Components = append(rep.Components, DiagComponent{Name: "数据目录", Status: "ok", Path: s.Paths.Local, Detail: fmt.Sprintf("本地数据 %.1f MiB", float64(dirSize(s.Paths.Local))/(1<<20))})
	if dbPath, dbErr := s.Paths.StateDBResolved(); dbErr != nil {
		rep.Components = append(rep.Components, DiagComponent{
			Name:   "配置与状态库",
			Status: "error",
			Path:   s.Paths.StateDB(),
			Detail: dbErr.Error(),
		})
		rep.Suggestions = append(rep.Suggestions, "状态库路径解析失败；请检查 LEE_SANDBOX_STATE_DB/活动指针与数据库权限，不要删除或覆盖现有数据库")
	} else {
		rep.Components = append(rep.Components, DiagComponent{Name: "配置与状态库", Status: "ok", Path: dbPath, Detail: fmt.Sprintf("%.1f KiB", float64(fileSizeOrZero(dbPath))/1024)})
	}
	// Sandbox proxy consistency. In fail-closed state-DB recovery mode the
	// Store is intentionally nil; report that state instead of panicking.
	if s.Store == nil {
		rep.Components = append(rep.Components, DiagComponent{
			Name:   "状态数据库服务",
			Status: "error",
			Path:   s.Paths.StateDB(),
			Detail: "状态数据库未打开（恢复模式）；沙箱与出口数据不会在此模式下读取或修改",
		})
	} else if all, err := s.Store.ListSandboxes(); err == nil {
		for _, sb := range all {
			if sb.Status == StatusRunning {
				ports, _ := s.Paths.LookupPorts(sb.ID)
				if !ProxyRunning(ports) {
					rep.Components = append(rep.Components, DiagComponent{Name: "沙箱代理 " + sb.Name, Status: "error", Detail: "沙箱标记为运行中，但宿主代理未监听", Fix: "proxy"})
					rep.Suggestions = append(rep.Suggestions, "运行「修复代理」重启未监听的宿主代理："+sb.Name)
				} else {
					rep.Components = append(rep.Components, DiagComponent{Name: "沙箱代理 " + sb.Name, Status: "ok", Detail: "宿主代理监听正常"})
				}
				if m := s.SandboxMeta(sb.ID); m.Favorite || len(m.Tags) > 0 {
					// metadata already shown on cards; nothing to probe here
				}
			}
		}
	}
	// Failed operations
	recentFail := 0
	for _, op := range s.Operations() {
		if op.Status == "failed" && op.FinishedAt != "" && op.FinishedAt > time.Now().Add(-24*time.Hour).UTC().Format("2006-01-02T15:04:05Z") {
			recentFail++
		}
	}
	if recentFail > 0 {
		rep.Suggestions = append(rep.Suggestions, fmt.Sprintf("最近 24 小时有 %d 个失败操作，可在「操作记录」查看详情与重试", recentFail))
	}
	if len(rep.Suggestions) == 0 {
		rep.Suggestions = append(rep.Suggestions, "未发现明显问题，所有关键组件状态正常")
	}
	return rep
}

func statusFromBool(ok bool) string {
	if ok {
		return "ok"
	}
	return "error"
}

// RepairDiagnostics runs one safe repair action: proxy (restart missing host
// proxies of running sandboxes), browser (close orphaned sandbox browsers for
// stopped sandboxes), clean-pids (remove stale pid files). It returns a
// receipt per affected sandbox.
func (s *Service) RepairDiagnostics(ctx context.Context, action string) ([]BatchResult, error) {
	if s.Store == nil {
		return nil, ErrStateDBRecoveryRequired
	}
	all, err := s.Store.ListSandboxes()
	if err != nil {
		return nil, err
	}
	results := []BatchResult{}
	op := s.BeginOp("repair", action, "诊断修复："+action)
	switch action {
	case "proxy":
		for _, sb := range all {
			if sb.Status != StatusRunning {
				continue
			}
			ports, _ := s.Paths.LookupPorts(sb.ID)
			if ProxyRunning(ports) {
				continue
			}
			res := BatchResult{ID: sb.ID, Name: sb.Name}
			_ = StopProxyAt(s.Paths.BrowserDir(sb.ID))
			if err := s.startProxy(ctx, sb, func(string) {}); err != nil {
				res.Error = err.Error()
			} else {
				res.OK = true
			}
			res.Status = string(sb.Status)
			results = append(results, res)
		}
	case "browser":
		for _, sb := range all {
			if sb.Status == StatusRunning {
				continue
			}
			state, err := s.browserProcessSnapshot(sb.ID)
			if err != nil || !state.Open || state.Unknown {
				continue
			}
			res := BatchResult{ID: sb.ID, Name: sb.Name}
			if err := s.CloseBrowser(ctx, sb.ID); err != nil {
				res.Error = err.Error()
			} else {
				res.OK = true
			}
			results = append(results, res)
		}
	case "clean-pids":
		for _, sb := range all {
			dir := s.Paths.BrowserDir(sb.ID)
			pidFile := filepath.Join(dir, browserPIDFile)
			if _, e := os.Stat(pidFile); os.IsNotExist(e) {
				continue
			}
			result := BatchResult{ID: sb.ID, Name: sb.Name, Status: string(sb.Status)}
			e := func() error {
				unlock, err := acquireBrowserProfileLock(dir, "diagnostics-clean-pids", "")
				if err != nil {
					return err
				}
				defer unlock()
				st, err := s.BrowserStatusFor(sb.ID)
				if err != nil {
					return err
				}
				if err := browserMutationBlocked(st); err != nil {
					return err
				}
				pid, _ := browserRecord(dir)
				if pid <= 0 || processAlive(pid) {
					return fmt.Errorf("进程身份未确认，已保留记录")
				}
				if err := os.Remove(pidFile); err != nil && !os.IsNotExist(err) {
					return err
				}
				return nil
			}()
			result.OK = e == nil
			if e != nil {
				result.Error = e.Error()
			}
			results = append(results, result)
		}
	default:
		err := fmt.Errorf("%w: 未知修复动作（%s）", ErrInvalid, action)
		s.FinishOp(op, err, "")
		return nil, err
	}
	detail := fmt.Sprintf("处理 %d 个对象", len(results))
	s.FinishOp(op, nil, detail)
	if len(results) > 0 {
		s.AddNotice("info", "诊断修复完成", action+"："+detail, "")
	}
	return results, nil
}

// ExportDiagnostics writes a secret-free, allowlisted zip with a per-file
// digest manifest and returns its path. Any write failure aborts and is
// reported as an error (never a successful export). See
// diagnostics_sanitize.go for the field allowlist and secret scanning.
func (s *Service) ExportDiagnostics(ctx context.Context) (string, DiagnosticsReport, error) {
	return s.exportDiagnosticsSafe(ctx)
}

// DiagnosticsFile resolves a generated diagnostics zip by base name only
// (path traversal is rejected).
// DiagnosticFiles lists previously exported diagnostic packages, newest first.
func (s *Service) DiagnosticFiles() []string {
	out := []string{}
	entries, err := os.ReadDir(filepath.Join(s.Paths.Local, "diagnostics"))
	if err != nil {
		return out
	}
	type item struct {
		name string
		mod  time.Time
	}
	list := []item{}
	for _, e := range entries {
		if !e.Type().IsRegular() || !diagnosticName.MatchString(e.Name()) {
			continue
		}
		mod := time.Time{}
		if info, ierr := e.Info(); ierr == nil {
			mod = info.ModTime()
		}
		list = append(list, item{name: e.Name(), mod: mod})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].mod.After(list[j].mod) })
	for _, it := range list {
		out = append(out, it.name)
	}
	return out
}

func (s *Service) DiagnosticsFile(name string) (string, error) {
	if !diagnosticName.MatchString(name) {
		return "", ErrNotFound
	}
	path := filepath.Join(s.Paths.Local, "diagnostics", name)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return "", ErrNotFound
	}
	return path, nil
}
