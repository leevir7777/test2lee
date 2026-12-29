package sbx

import (
	"context"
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

// EnvAsset is one downloadable/installable environment component.
type EnvAsset struct {
	ID        string   `json:"id"`
	Kind      string   `json:"kind"` // rootfs | engine | proxy | installer
	Name      string   `json:"name"`
	Version   string   `json:"version,omitempty"`
	Path      string   `json:"path"`
	Bytes     int64    `json:"bytes"`
	Active    bool     `json:"active"`
	InUse     bool     `json:"in_use"`
	UsedBy    []string `json:"used_by,omitempty"`
	Removable bool     `json:"removable"`
	Reason    string   `json:"reason,omitempty"`
}

// EnvCacheItem is one re-downloadable cache that can be cleared safely.
type EnvCacheItem struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Path      string `json:"path"`
	Bytes     int64  `json:"bytes"`
	Removable bool   `json:"removable"`
	Reason    string `json:"reason,omitempty"`
}

// EnvAssetsReport is the environment cache/runtime management page model.
type EnvAssetsReport struct {
	LocalRoot  string         `json:"local_root"`
	TotalBytes int64          `json:"total_bytes"`
	Assets     []EnvAsset     `json:"assets"`
	Caches     []EnvCacheItem `json:"caches"`
	CacheBytes int64          `json:"cache_bytes"`
	Note       string         `json:"note"`
}

func removeUnusedPartialFiles(dir string) []string {
	out := []string{}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return out
	}
	for _, e := range entries {
		if !e.IsDir() && (strings.HasSuffix(e.Name(), ".partial") || strings.HasSuffix(e.Name(), ".part")) {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	return out
}

// EnvAssets lists rootfs images, browser engines, proxy cores and caches with
// reference counts so destructive actions can be blocked in the UI and API.
func (s *Service) EnvAssets() EnvAssetsReport {
	rep := EnvAssetsReport{LocalRoot: s.Paths.Local, Assets: []EnvAsset{}, Caches: []EnvCacheItem{}}
	// Recovery mode runs with Store == nil (GET /api/env-assets remains on the
	// recovery whitelist for read-only inspection). List filesystem assets
	// without sandbox reference counts instead of dereferencing the nil store.
	var all []*Sandbox
	var lookupErr error
	if s.Store != nil {
		all, lookupErr = s.Store.ListSandboxes()
	}
	running := map[string]bool{}
	for _, sb := range all {
		if sb.Status == StatusRunning {
			running[sb.ID] = true
		}
	}
	activeRootfs, _ := s.Paths.Rootfs()
	// Rootfs images
	if entries, err := os.ReadDir(s.Paths.RootfsDir()); err == nil {
		for _, e := range entries {
			name := strings.ToLower(e.Name())
			if e.IsDir() || strings.HasPrefix(name, ".") ||
				!(strings.HasSuffix(name, ".tar") || strings.HasSuffix(name, ".tar.gz") || strings.HasSuffix(name, ".tgz")) {
				continue
			}
			path := filepath.Join(s.Paths.RootfsDir(), e.Name())
			item := EnvAsset{ID: "rootfs:" + e.Name(), Kind: "rootfs", Name: e.Name(), Path: path, Bytes: fileSizeOrZero(path), Active: path == activeRootfs}
			item.Removable = !item.Active || len(all) == 0
			if item.Active && len(all) > 0 {
				item.Reason = fmt.Sprintf("当前默认镜像且仍有 %d 个沙箱；删除后无法新建或重建沙箱", len(all))
			} else if item.Active {
				item.Reason = "当前默认镜像（没有沙箱时仍可删除，之后重新下载）"
			}
			rep.Assets = append(rep.Assets, item)
		}
	}
	// Browser engines
	if engines, err := ListEngines(s.Paths); err == nil {
		var selected []*Engine
		for _, sb := range all {
			current, e := s.resolveBrowserEngine(sb, engines)
			if e != nil {
				lookupErr = e
				continue
			}
			selected = append(selected, current)
		}
		pref := s.Prefs()
		for _, e := range engines {
			root := filepath.Join(s.Paths.BrowserEnginesDir(), e.Provider, e.Version)
			item := EnvAsset{ID: e.ID, Kind: "engine", Name: e.Provider + " " + e.Version, Version: e.Version, Path: root}
			if !safeWithin(root, e.Exe) {
				item.Path = filepath.Dir(e.Exe)
			}
			item.Bytes = dirSize(item.Path)
			if lookupErr != nil || s.Store == nil {
				item.Reason = "无法核实沙箱的内核选择，请先核对设置"
			}
			if e.Provider == "fingerprint-chromium" && e.Version == pref.DefaultEngineVersion {
				item.InUse = true
				item.UsedBy = append(item.UsedBy, "默认版本")
			}
			for i, eng := range selected {
				if eng.Name == e.Provider && eng.Version == e.Version && lookupErr == nil {
					item.InUse = true
					item.UsedBy = append(item.UsedBy, all[i].Name)
				}
			}
			if item.InUse {
				item.Reason = "正被沙箱或默认设置引用，请先切换版本"
			}
			if !independentVersionFolder(s.Paths, e) {
				item.Reason = "此目录含其他程序或不是独立版本目录，已保留"
			}
			item.Removable = !item.InUse && item.Reason == ""
			rep.Assets = append(rep.Assets, item)
		}
	}
	// Proxy cores are required runtime components, listed but not removable.
	for _, item := range []struct {
		name string
		fn   func(Paths) (string, error)
	}{
		{"mihomo 内核", ClashCore}, {"Xray 内核", XrayCore}, {"sing-box 内核", ProxyCore},
	} {
		if p, err := item.fn(s.Paths); err == nil {
			rep.Assets = append(rep.Assets, EnvAsset{ID: "proxy:" + item.name, Kind: "proxy", Name: item.name, Path: p, Bytes: fileSizeOrZero(p), Active: true, InUse: true, Removable: false, Reason: "代理运行必需组件"})
		}
	}
	// Caches
	addCache := func(id, name, path string, removable bool, reason string) {
		b := dirSize(path)
		if _, err := os.Stat(path); err != nil {
			return
		}
		item := EnvCacheItem{ID: id, Name: name, Path: path, Bytes: b, Removable: removable, Reason: reason}
		rep.Caches = append(rep.Caches, item)
		rep.CacheBytes += b
	}
	installers := filepath.Join(s.Paths.Local, "runtime-installers")
	addCache("installers", "运行时安装包缓存", installers, true, "WSL/组件安装程序缓存，可重新下载")
	// Partial downloads
	partialBytes := int64(0)
	for _, dir := range []string{s.Paths.RootfsDir(), s.Paths.BrowserEnginesDir(), s.Paths.BrowserAssetsDir(), installers} {
		for _, p := range removeUnusedPartialFiles(dir) {
			partialBytes += fileSizeOrZero(p)
		}
	}
	rep.Caches = append(rep.Caches, EnvCacheItem{ID: "partials", Name: "未完成的下载碎片", Path: s.Paths.Local, Bytes: partialBytes, Removable: true, Reason: "中断下载留下的 .partial/.part 文件"})
	rep.CacheBytes += partialBytes
	// Per-sandbox browser caches summary
	browserCacheTotal := int64(0)
	for _, sb := range all {
		def := filepath.Join(browserProfileDir(s.Paths, sb.ID), "Default")
		for _, d := range browserCacheDirs {
			browserCacheTotal += dirSize(filepath.Join(def, d))
		}
	}
	if browserCacheTotal > 0 {
		rep.Caches = append(rep.Caches, EnvCacheItem{ID: "browser-caches", Name: "浏览器页面缓存（全部沙箱）", Path: s.Paths.BrowsersDir(), Bytes: browserCacheTotal, Removable: true, Reason: "各沙箱 profile 的 Cache/Code Cache/GPUCache；也可在沙箱「浏览器」页单独清理"})
		rep.CacheBytes += browserCacheTotal
	}
	sort.Slice(rep.Assets, func(i, j int) bool {
		if rep.Assets[i].Kind != rep.Assets[j].Kind {
			return rep.Assets[i].Kind < rep.Assets[j].Kind
		}
		return rep.Assets[i].Name < rep.Assets[j].Name
	})
	for _, a := range rep.Assets {
		rep.TotalBytes += a.Bytes
	}
	rep.Note = "有运行中或已绑定沙箱的浏览器内核不可删除；rootfs 在仍有沙箱时作为默认镜像受保护。运行环境卸载只允许对已停止的沙箱执行。"
	return rep
}

func safeWithin(root, path string) bool {
	rootAbs, err1 := filepath.Abs(root)
	pathAbs, err2 := filepath.Abs(path)
	if err1 != nil || err2 != nil {
		return false
	}
	rel, err := filepath.Rel(rootAbs, pathAbs)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && rel != "."
}

// Only remove an unambiguous, standalone provider/version directory.
// Legacy packages and folders containing a second launcher are not ours.
func independentVersionFolder(p Paths, e EngineChoice) bool {
	root := p.BrowserEnginesDir()
	dir := filepath.Join(root, e.Provider, e.Version)
	if !looksVersion(e.Version) || filepath.Base(e.Provider) != e.Provider || !filepath.IsLocal(e.Provider) || e.Provider == "." || !safeWithin(root, dir) || !safeWithin(dir, e.Exe) {
		return false
	}
	for _, path := range []string{root, filepath.Dir(dir), dir} {
		st, err := os.Lstat(path)
		if err != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
			return false
		}
	}
	found := false
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&os.ModeSymlink != 0 {
			return ErrInvalid
		}
		switch strings.ToLower(d.Name()) {
		case "chrome.exe":
			if found || !sameBrowserProfilePath(path, e.Exe) || browserBinary(path) == "" {
				return ErrInvalid
			}
			found = true
		case "chrome.engine.exe", "chrome.exe.codesandbox-launcher.json", "code-sandbox-startup-health.json":
			return ErrInvalid
		}
		return nil
	})
	return found && err == nil
}

// DeleteEnvAsset removes one rootfs image or browser engine version after
// re-checking references. Never follows paths outside the data root.
func (s *Service) DeleteEnvAsset(id string) error {
	// Recovery mode has no business store, so sandbox references cannot be
	// verified. Fail closed instead of treating the reference list as empty.
	if s == nil || s.Store == nil {
		return ErrStateDBRecoveryRequired
	}
	if strings.HasPrefix(id, "rootfs:") {
		unlock, err := lockInstall("rootfs")
		if err != nil {
			return err
		}
		defer unlock()
	}
	if strings.HasPrefix(id, "engine:") {
		unlock, err := engineInventoryLock(s.Paths)
		if err != nil {
			return err
		}
		defer unlock()
	}
	rep := s.EnvAssets()
	for _, a := range rep.Assets {
		if a.ID != id {
			continue
		}
		if !a.Removable {
			return fmt.Errorf("%w: %s", ErrInvalid, firstNonEmpty(a.Reason, "该组件不可删除"))
		}
		if a.Kind == "rootfs" {
			if !safeWithin(s.Paths.RootfsDir(), a.Path) {
				return fmt.Errorf("%w: 路径不在 rootfs 目录内", ErrInvalid)
			}
			if err := os.Remove(a.Path); err != nil {
				return err
			}
		} else if a.Kind == "engine" {
			if !safeWithin(s.Paths.BrowserEnginesDir(), a.Path) {
				return fmt.Errorf("%w: 路径不在浏览器内核目录内", ErrInvalid)
			}
			// Remove the version directory, then prune an empty provider directory.
			if err := os.RemoveAll(a.Path); err != nil {
				return err
			}
			providerDir := filepath.Dir(a.Path)
			if entries, err := os.ReadDir(providerDir); err == nil && len(entries) == 0 && safeWithin(s.Paths.BrowserEnginesDir(), providerDir) && providerDir != filepath.Clean(s.Paths.BrowserEnginesDir()) {
				_ = os.Remove(providerDir)
			}
		} else {
			return fmt.Errorf("%w: 该组件类型不可删除", ErrInvalid)
		}
		op := s.BeginOp("env-delete", a.ID, "删除组件 "+a.Name)
		s.FinishOp(op, nil, fmt.Sprintf("释放 %d 字节", a.Bytes))
		return nil
	}
	return ErrNotFound
}

// DeleteEngine removes one browser engine version when no sandbox uses it.
func (s *Service) DeleteEngine(id, provider, version string) error {
	return s.DeleteEnvAsset("engine:" + provider + ":" + version)
}

// ClearEnvCache clears re-downloadable caches by id (empty id clears all
// removable caches). Browser profiles and login data are never touched except
// browser-caches which removes only cache subdirectories of closed browsers.
func (s *Service) ClearEnvCache(id string) (int64, error) {
	// Cache cleanup also consults sandboxes (browser profiles) and records an
	// operation in the state DB; refuse before BeginOp with Store == nil.
	if s == nil || s.Store == nil {
		return 0, ErrStateDBRecoveryRequired
	}
	if id != "" && id != "installers" && id != "partials" && id != "browser-caches" {
		return 0, fmt.Errorf("%w: 缓存项无效（%s）", ErrInvalid, id)
	}
	if id == "" || id == "partials" {
		unlock, err := lockInstall("rootfs")
		if err != nil {
			return 0, err
		}
		defer unlock()
	}
	var freed int64
	op := s.BeginOp("env-cache-clear", id, "清理环境缓存")
	all, listErr := s.Store.ListSandboxes()
	if listErr != nil {
		s.FinishOp(op, listErr, "")
		return 0, listErr
	}
	if id == "" || id == "installers" {
		dir := filepath.Join(s.Paths.Local, "runtime-installers")
		freed += dirSize(dir)
		if err := os.RemoveAll(dir); err != nil {
			s.FinishOp(op, err, "")
			return 0, err
		}
	}
	if id == "" || id == "partials" {
		for _, dir := range []string{s.Paths.RootfsDir(), s.Paths.BrowserEnginesDir(), s.Paths.BrowserAssetsDir(), filepath.Join(s.Paths.Local, "runtime-installers")} {
			for _, p := range removeUnusedPartialFiles(dir) {
				freed += fileSizeOrZero(p)
				_ = os.Remove(p)
			}
		}
	}
	if id == "" || id == "browser-caches" {
		var cacheErrs []error
		for _, sb := range all {
			// Read-only probe: cache cleanup must not allocate missing ports.
			ports, perr := s.Paths.LookupPorts(sb.ID)
			if perr != nil && !errors.Is(perr, ErrPortsNotAllocated) {
				// Corrupt/unreadable port metadata is not "no browser": fail
				// closed for this profile and surface the error.
				cacheErrs = append(cacheErrs, fmt.Errorf("沙箱 %s 端口记录不可读: %w", sb.ID, perr))
				continue
			}
			workDir := s.Paths.BrowserDir(sb.ID)
			unlock, lockErr := acquireBrowserProfileLock(workDir, "browser-global-cache", "")
			if lockErr != nil {
				if errors.Is(lockErr, ErrSandboxOpBusy) {
					continue // a live profile operation owns the lock; skip safely
				}
				cacheErrs = append(cacheErrs, fmt.Errorf("沙箱 %s 浏览器锁不可用: %w", sb.ID, lockErr))
				continue
			}
			func() {
				defer func() { _ = unlock() }()
				st, serr := s.BrowserStatusFor(sb.ID)
				if serr != nil {
					cacheErrs = append(cacheErrs, fmt.Errorf("沙箱 %s 浏览器状态不可读: %w", sb.ID, serr))
					return
				}
				if err := browserMutationBlocked(st); err != nil {
					cacheErrs = append(cacheErrs, fmt.Errorf("沙箱 %s 浏览器状态不安全，已跳过缓存清理: %w", sb.ID, err))
					return
				}
				if ports.Debug > 0 && browserAlreadyOpen(ports) {
					return
				}
				def := filepath.Join(browserProfileDir(s.Paths, sb.ID), "Default")
				for _, d := range browserCacheDirs {
					dir := filepath.Join(def, d)
					b := dirSize(dir)
					if err := os.RemoveAll(dir); err == nil {
						freed += b
					}
				}
			}()
		}
		if len(cacheErrs) > 0 {
			joined := errors.Join(cacheErrs...)
			s.FinishOp(op, joined, fmt.Sprintf("部分浏览器缓存已释放 %d 字节，但存在失败项", freed))
			return freed, joined
		}
	}
	s.FinishOp(op, nil, fmt.Sprintf("释放 %d 字节", freed))
	return freed, nil
}

// UninstallRuntime removes the WSL distribution of a stopped sandbox while
// keeping its state record and persistent data. Starting it again recreates
// the runtime from the current rootfs and restores the newest workspace backup.
func (s *Service) UninstallRuntime(ctx context.Context, id string) error {
	sb, err := s.get(id)
	if err != nil {
		return err
	}
	if s.runtime == nil {
		return fmt.Errorf("%w: 运行时管理不可用", ErrInvalid)
	}
	// Serialize against concurrent delete/uninstall for the same sandbox.
	unlock, lockErr := s.acquireSandboxOpLock(sb.ID, "uninstall", "")
	if lockErr != nil {
		return lockErr
	}
	defer unlock()

	if sb, err = s.modeAfterLock(sb, true); err != nil {
		return err
	}
	if usesLima {
		if pending, err := s.firstLimaMarker(sb); err != nil {
			return err
		} else if pending {
			return fmt.Errorf("%w: 首次启动完成前无法卸载虚拟机", ErrInvalid)
		}
	}
	// One observation: Unknown/query error is never folded into Absent.
	state, running, oerr := s.runtime.RuntimeObserve(sb)
	if oerr != nil || state == RuntimeUnknown {
		return fmt.Errorf("无法确认沙箱 %s 的 WSL 运行时状态（%v），为避免误删已拒绝卸载；请检查 WSL 后重试", sb.Name, oerr)
	}
	if sb.Status == StatusRunning || running {
		return fmt.Errorf("%w: 沙箱正在运行，请先停止再卸载运行环境", ErrInvalid)
	}
	savedPorts, portErr := s.Paths.LookupPorts(sb.ID)
	if portErr != nil && !errors.Is(portErr, ErrPortsNotAllocated) {
		return fmt.Errorf("无法读取端口记录，已拒绝卸载以避免误删/覆盖: %w", portErr)
	}
	hasPorts := portErr == nil
	generation := ""
	if hasPorts {
		generation = s.currentLeaseGeneration(sb.ID, savedPorts)
	}
	allocations := s.currentLeaseAllocations(sb.ID, generation, savedPorts)
	if state == RuntimeAbsent {
		releaseNetwork, err := s.lockGuestMembership(ctx)
		if err != nil {
			return err
		}
		defer releaseNetwork()
		if err := s.reconcileGuestDeparture(sb.ID, false); err != nil {
			return err
		}
		// Confirmed absent + not running: route leftover lock/sidecar cleanup
		// through the lease manager (owner-scoped, gone-gated). The old raw
		// ReleasePorts + empty-generation release bypass is gone.
		if _, blocked, rerr := s.releaseOwnerPortsAfterGone(sb.ID, savedPorts, true); rerr != nil || len(blocked) > 0 {
			msg := fmt.Sprintf("运行时已不存在，但端口租约/锁清理未完成（err=%v blocked=%d），端口记录保留", rerr, len(blocked))
			sb.Status = StatusError
			sb.LastError = msg
			_ = s.Store.SaveSandbox(sb)
			return errors.New(msg)
		}
		return fmt.Errorf("%w: 运行环境已不存在，无需卸载", ErrInvalid)
	}
	releaseProfiles, err := s.lockRebuildProfiles(ctx, sb.ID)
	if err != nil {
		return err
	}
	defer releaseProfiles()
	op := s.BeginOp("runtime-uninstall", sb.ID, "卸载运行环境 "+sb.Name)
	// Never uninstall without a freshly verified workspace backup: otherwise
	// the next start would rebuild an empty runtime and the data would be lost.
	info, berr := s.backupWorkspace(sb, "卸载前自动备份")
	if berr != nil {
		s.FinishOp(op, berr, "未卸载")
		return fmt.Errorf("卸载前备份失败，已取消卸载：%w", berr)
	}
	// Desktop and browser starts are excluded until this operation finishes.
	// Do not close the user's windows or discard the profiles with the WSL VM.
	if err := ctx.Err(); err != nil {
		s.FinishOp(op, err, "备份已保存："+info.ID)
		return err
	}
	releaseNetwork, err := s.lockGuestMembership(ctx)
	if err != nil {
		s.FinishOp(op, err, "")
		return err
	}
	defer releaseNetwork()
	if perr := StopProxyAt(s.Paths.BrowserDir(sb.ID)); perr != nil {
		msg := fmt.Sprintf("代理停止未确认（%v），已取消卸载；备份 %s 已保留", perr, info.ID)
		sb.Status = StatusError
		sb.LastError = msg
		_ = s.Store.SaveSandbox(sb)
		s.FinishOp(op, perr, "备份已保存："+info.ID)
		return errors.New(msg)
	}
	delRes := s.removeWSLGeneration(sb)
	gone, gerr := s.runtime.ConfirmRuntimeGone(sb)
	if gone && gerr == nil && delRes.QueryError == nil && delRes.DeleteError == nil && !delRes.GoneUnconfirmed {
		delRes.DeleteError = s.resetRebuildBrowserRuntime(sb.ID)
	}
	if delRes.QueryError != nil || delRes.DeleteError != nil || delRes.GoneUnconfirmed || gerr != nil || !gone {
		// The entity may still be registered or its state is unknown: keep
		// ports, locks and the DB status, and surface the diagnostic.
		msg := fmt.Sprintf("卸载运行时失败（删除错误：%v；查询错误：%v；状态确认：%v gone=%v）；备份 %s 已保留，端口未释放",
			delRes.DeleteError, delRes.QueryError, gerr, gone, info.ID)
		sb.Status = StatusError
		sb.LastError = msg
		_ = s.Store.SaveSandbox(sb)
		s.FinishOp(op, errors.New(msg), "备份已保存："+info.ID)
		return errors.New(msg)
	}
	if err := s.reconcileGuestDeparture(sb.ID, false); err != nil {
		s.FinishOp(op, err, "已保留端口，请重试")
		return err
	}
	// Confirmed unregistered and not running: release gated leases/locks and
	// clear both ports.json copies. Generation-bearing leases are strict;
	// legacy lock-only records use the owner-scoped terminal cleanup.
	var released []int
	var blocked []PortLease
	var rerr error
	if generation != "" {
		released, blocked, rerr = s.releaseRuntimePortsWithAllocations(sb.ID, generation, allocations, savedPorts, true)
	} else {
		released, blocked, rerr = s.releaseOwnerPortsAfterGone(sb.ID, savedPorts, true)
	}
	if rerr != nil || len(blocked) > 0 {
		msg := fmt.Sprintf("运行时已注销，但部分端口租约释放失败（released=%v err=%v blocked=%d），端口记录保留", released, rerr, len(blocked))
		sb.Status = StatusError
		sb.LastError = msg
		_ = s.Store.SaveSandbox(sb)
		s.FinishOp(op, errors.New(msg), "备份已保存："+info.ID)
		return errors.New(msg)
	}
	sb.Status = StatusStopped
	sb.LastError = "运行环境已卸载（下次启动将自动重建并恢复备份 " + info.ID + "）"
	if err := s.Store.SaveSandbox(sb); err != nil {
		s.FinishOp(op, err, "")
		return err
	}
	if delRes.DeleteError != nil {
		s.FinishOp(op, nil, fmt.Sprintf("已注销发行版并释放端口，但部分宿主目录清理失败：%v；备份 %s 已验证可恢复", delRes.DeleteError, info.ID))
		return fmt.Errorf("卸载完成但部分目录清理失败：%w（备份 %s 已保留）", delRes.DeleteError, info.ID)
	}
	s.FinishOp(op, nil, "已卸载 WSL 发行版与运行目录；备份 "+info.ID+" 已验证可恢复")
	return nil
}

func (s *Service) ensureRuntimeForStart(ctx context.Context, sb *Sandbox, log func(string)) error {
	if sb.webOnly() {
		return errFullSandboxRequired
	}
	// Best-effort orphan lease/lock sweep on the start path. Owners that still
	// exist and Unknown runtimes are never reaped.
	s.sweepOrphanPortLeases()

	if s.runtime == nil {
		return errors.New("运行时管理不可用")
	}
	state, qerr := s.runtime.QueryRuntimeState(sb)
	if qerr != nil || state == RuntimeUnknown {
		// Do not rebuild over a possibly-live instance when WSL queries fail.
		return fmt.Errorf("无法确认运行时状态（%v），拒绝自动重建；请检查 WSL 后重试", qerr)
	}
	if state == RuntimeInstalled {
		// Recovery after an interruption between a successful first Lima
		// creation and consuming its marker. QueryRuntimeState checked ownership.
		if usesLima && s.runtime.limaService != nil {
			if initial, err := s.firstLimaMarker(sb); err != nil {
				return err
			} else if initial {
				if err := s.Store.DeleteSetting(firstLimaPrefix + sb.ID); err != nil {
					return err
				}
			}
		}
		// Start/repair is an allowed allocation action: EnsurePorts only fills a
		// missing record. A corrupt record is reported rather than overwritten.
		ports, perr := s.Paths.EnsurePorts(sb.ID)
		if perr != nil {
			return fmt.Errorf("启动前端口记录不可用: %w", perr)
		}
		// Empty generation preserves the existing sidecar generation; this
		// start path must not downgrade/erase it.
		return s.touchSandboxLeases(sb.ID, "", ports, LeaseActive)
	}
	if usesLima && state == RuntimeAbsent && s.runtime.limaService != nil {
		if initial, err := s.firstLimaPending(sb); err != nil {
			return err
		} else if initial {
			return s.provisionFirstLima(ctx, sb, log)
		}
	}
	backups, berr := s.ListBackups(sb.ID)
	if berr != nil || len(backups) == 0 {
		return fmt.Errorf("运行环境不存在且没有可用工作区备份，拒绝重建空白环境（请先从备份库恢复）")
	}
	archive := filepath.Join(s.Paths.BackupsDir(sb.ID), backups[0].ID, "workspace.tar.gz")
	// Stage a private verified copy: digest and structure checks apply to the
	// exact bytes that are then extracted, closing the tamper window.
	staged, cleanupStage, serr := stageVerifiedBackup(backups[0], archive, filepath.Join(s.Paths.BackupsDir(sb.ID), ".staging"))
	if serr != nil {
		return fmt.Errorf("最近的工作区备份 %s 不可用，拒绝重建：%w", backups[0].ID, serr)
	}
	defer cleanupStage()
	ports, err := s.Paths.EnsurePorts(sb.ID)
	if err != nil {
		return err
	}
	generation := fmt.Sprintf("start-%s", time.Now().UTC().Format("20060102-150405"))
	if aerr := s.acquireSandboxLeases(sb.ID, generation, ports); aerr != nil {
		// A lease conflict means another owner/generation holds these ports;
		// do not proceed to create a runtime on top of it.
		return fmt.Errorf("端口租约获取失败，已拒绝重建：%w", aerr)
	}
	log("运行环境不存在，正在从 rootfs 重建并恢复备份 " + backups[0].ID + " …")
	if err := s.runtime.Create(ctx, sb, ports, writer(log)); err != nil {
		// Clean up a half-registered runtime so the next start does not treat it
		// as complete and skip restoration. A cleanup failure is surfaced rather
		// than ignored; stable port reservations are never released here.
		if cerr := s.cleanupFailedStartRuntime(sb, err); cerr != nil {
			return fmt.Errorf("重建运行环境失败：%w；%v", err, cerr)
		}
		return fmt.Errorf("重建运行环境失败（半成品已清理）：%w", err)
	}
	if err := s.restoreWorkspace(sb, workspaceRestore{ctx, staged, backups[0]}); err != nil {
		// Do not leave a blank registered runtime behind: a later start would
		// see Registered==true and skip restoration. Surface cleanup errors.
		if cerr := s.cleanupFailedStartRuntime(sb, err); cerr != nil {
			return fmt.Errorf("运行环境重建后恢复备份 %s 失败：%w；%v", backups[0].ID, err, cerr)
		}
		return fmt.Errorf("运行环境重建后恢复备份 %s 失败，已移除空白运行环境：%w", backups[0].ID, err)
	}
	if err := s.touchSandboxLeases(sb.ID, generation, ports, LeaseActive); err != nil {
		return err
	}
	log("已恢复最近工作区备份：" + backups[0].ID)
	return nil
}

// Template is a reusable non-secret sandbox preset.
type Template struct {
	ID               string `json:"id"`
	Name             string `json:"name"`
	Description      string `json:"description,omitempty"`
	Version          int    `json:"version"`
	SourceSandboxID  string `json:"source_sandbox_id,omitempty"`
	Timezone         string `json:"timezone,omitempty"`
	Locale           string `json:"locale,omitempty"`
	BypassMode       string `json:"bypass_mode,omitempty"`
	BypassRulesJSON  string `json:"bypass_rules_json,omitempty"`
	ClaudeConfigJSON string `json:"claude_config_json,omitempty"`
	CreatedAt        string `json:"created_at"`
	UpdatedAt        string `json:"updated_at"`
}

const templatesKey = "sandbox_templates"

func (s *Service) ListTemplates() []Template {
	out := []Template{}
	if raw, err := s.Store.Setting(templatesKey); err == nil && raw != "" {
		_ = json.Unmarshal([]byte(raw), &out)
	}
	return out
}

func (s *Service) saveTemplates(list []Template) error {
	raw, err := json.Marshal(list)
	if err != nil {
		return err
	}
	return s.Store.SetSetting(templatesKey, string(raw))
}

// CreateTemplate records a sandbox's non-secret settings (no egress links,
// credentials, browser login data or tokens) as a reusable template.
func (s *Service) CreateTemplate(sandboxID, name, description string) (Template, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return Template{}, fmt.Errorf("%w: 模板名称不能为空", ErrInvalid)
	}
	var src *Sandbox
	if sandboxID != "" {
		sb, err := s.get(sandboxID)
		if err != nil {
			return Template{}, err
		}
		src = sb
	}
	t := Template{ID: "tpl_" + randomHex(6), Name: name, Description: strings.TrimSpace(description), Version: 1, SourceSandboxID: sandboxID, Timezone: "UTC", Locale: "en_US.UTF-8", BypassMode: "off", ClaudeConfigJSON: NewClaudeConfig().JSON(), CreatedAt: now(), UpdatedAt: now()}
	if src != nil {
		t.Timezone, t.Locale, t.BypassMode, t.BypassRulesJSON, t.ClaudeConfigJSON = src.Timezone, src.Locale, src.BypassMode, src.BypassRulesJSON, src.ClaudeConfigJSON
		t.SourceSandboxID = src.ID
	}
	all := s.ListTemplates()
	all = append(all, t)
	if err := s.saveTemplates(all); err != nil {
		return Template{}, err
	}
	return t, nil
}

// UpdateTemplate edits a template and increments its version.
func (s *Service) UpdateTemplate(id, name, description string) (Template, error) {
	all := s.ListTemplates()
	for i := range all {
		if all[i].ID == id {
			if n := strings.TrimSpace(name); n != "" {
				all[i].Name = n
			}
			all[i].Description = strings.TrimSpace(description)
			all[i].Version++
			all[i].UpdatedAt = now()
			if err := s.saveTemplates(all); err != nil {
				return Template{}, err
			}
			return all[i], nil
		}
	}
	return Template{}, ErrNotFound
}

// DeleteTemplate removes a template preset.
func (s *Service) DeleteTemplate(id string) error {
	all := s.ListTemplates()
	for i := range all {
		if all[i].ID == id {
			all = append(all[:i], all[i+1:]...)
			return s.saveTemplates(all)
		}
	}
	return ErrNotFound
}

// CreateFromTemplate creates a new stopped sandbox from a template (new id,
// new ports, no credentials copied). An egress can be selected explicitly.
func (s *Service) CreateFromTemplate(ctx context.Context, templateID, name, egressID string, log func(string)) (*Sandbox, error) {
	if log == nil {
		log = func(string) {}
	}
	var tpl *Template
	for _, t := range s.ListTemplates() {
		if t.ID == templateID {
			tc := t
			tpl = &tc
			break
		}
	}
	if tpl == nil {
		return nil, ErrNotFound
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = tpl.Name + "-实例"
	}
	if len([]rune(name)) > 64 {
		return nil, fmt.Errorf("%w: 名称过长", ErrInvalid)
	}
	egresses, _ := s.Store.ListEgresses()
	if len(egresses) == 0 && strings.TrimSpace(egressID) == "" {
		return nil, fmt.Errorf("%w: 还没有可用出口，请先添加节点（模板不保存节点凭据）", ErrInvalid)
	}
	chosen := strings.TrimSpace(egressID)
	if chosen == "" {
		chosen = egresses[0].ID
	}
	if _, err := s.Store.GetEgress(chosen); err != nil {
		return nil, fmt.Errorf("%w: 出口不存在", ErrInvalid)
	}
	sb, err := s.Create(ctx, name, chosen, log)
	if err != nil {
		return nil, err
	}
	if tpl.Timezone != "" {
		sb.Timezone = tpl.Timezone
	}
	if tpl.Locale != "" {
		sb.Locale = tpl.Locale
	}
	sb.BypassMode, sb.BypassRulesJSON = tpl.BypassMode, tpl.BypassRulesJSON
	sb.ClaudeConfigJSON = tpl.ClaudeConfigJSON
	if err := s.Store.SaveSandbox(sb); err != nil {
		return nil, err
	}
	return sb, nil
}

// SandboxResources reports measured capacity and startup minimums. Configured
// is a legacy field. Never fill a missing measurement with a VM allocation.
type SandboxResources struct {
	SandboxID       string            `json:"sandbox_id"`
	ResourceScope   string            `json:"resource_scope"`
	Admission       ResourceAdmission `json:"admission"`
	AdmissionStatus string            `json:"admission_status"`
	AdmissionNote   string            `json:"admission_note"`
	HostDiskFreeMB  *int64            `json:"host_disk_free_mb"`
	HostVolume      string            `json:"host_volume"`
	Configured      string            `json:"configured"`
	ConfiguredNote  string            `json:"configured_note"`
	ProbeStatus     string            `json:"probe_status"`
	ActualAvailable bool              `json:"actual_available"`
	CPUs            int               `json:"cpus,omitempty"`
	MemoryMB        int64             `json:"memory_mb,omitempty"`
	MemoryAvailable int64             `json:"memory_available_mb"`
	DiskTotalMB     int64             `json:"disk_total_mb,omitempty"`
	DiskUsedMB      int64             `json:"disk_used_mb"`
	DiskFreeMB      int64             `json:"disk_free_mb"`
	HostTotalMB     int64             `json:"host_total_mb,omitempty"`
	Note            string            `json:"note"`
}

// Use stable kernel field names, independent of the language chosen for the
// sandbox. Keep the record separate from any WSL or bash locale diagnostics.
const wslResourceProbe = `set -euo pipefail
export LC_ALL=C
cpu=$(nproc)
memory=$(awk '
  $1=="MemTotal:" && $3=="kB" { total=$2; nt++ }
  $1=="MemAvailable:" && $3=="kB" { available=$2; na++ }
  END { if (nt!=1 || na!=1) exit 1; print total,available }
' /proc/meminfo)
disk=$(df -k --output=size,used,avail -- /workspace | awk 'NR==2 && NF==3 { print $1,$2,$3 }')
printf 'LEE_RESOURCES cpu %s mem_kib %s disk_kib %s\n' "$cpu" "$memory" "$disk"
`

func (res *SandboxResources) acceptProbe(out string) bool {
	var fields []string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "LEE_RESOURCES ") {
			continue
		}
		if fields != nil {
			return false
		}
		fields = strings.Fields(line)
	}
	if len(fields) != 10 || fields[1] != "cpu" || fields[3] != "mem_kib" || fields[6] != "disk_kib" {
		return false
	}
	var values [6]int64
	for i, field := range [...]int{2, 4, 5, 7, 8, 9} {
		n, err := strconv.ParseUint(fields[field], 10, 63)
		if err != nil {
			return false
		}
		values[i] = int64(n)
	}
	cpu, memory, available := values[0], values[1], values[2]
	total, used, free := values[3], values[4], values[5]
	if cpu == 0 || cpu > 1<<31-1 || memory < 1024 || available > memory ||
		total < 1024 || used > total || free > total-used {
		return false
	}
	res.CPUs = int(cpu)
	res.MemoryMB, res.MemoryAvailable = memory/1024, available/1024
	res.DiskTotalMB, res.DiskUsedMB, res.DiskFreeMB = total/1024, used/1024, free/1024
	return true
}

func resourceRuntimeName() string {
	if usesLima {
		return "Lima 虚拟机"
	}
	return "WSL"
}

// Resources measures the live guest on every refresh. A stopped guest can
// report host disk space, but not the Linux counters or workspace capacity.
func (s *Service) Resources(ctx context.Context, id string) (SandboxResources, error) {
	sb, err := s.Store.GetSandbox(id)
	if err != nil {
		return SandboxResources{}, err
	}
	if sb.webOnly() {
		return SandboxResources{}, errFullSandboxRequired
	}
	a, _, err := s.Store.resourceAdmission(sb.ID)
	if err != nil {
		return SandboxResources{}, err
	}
	res := SandboxResources{
		SandboxID: sb.ID, ResourceScope: guestResourceScope(), Configured: "{}", Admission: a,
		ConfiguredNote: "WSL2 各发行版共享 CPU 和内存。磁盘数据来自 /workspace 所在文件系统。Lee 未设置单个沙箱的资源配额。",
	}
	if usesLima {
		res.ConfiguredNote = "CPU 和内存为当前虚拟机内 Linux 的实测值。磁盘数据来自 /workspace 所在文件系统，可能与虚拟磁盘配置容量不同。"
	}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	running, err := s.runtime.ObserveContext(ctx, sb)
	switch {
	case err != nil:
		res.ProbeStatus, res.Note = "unknown", "无法确认 "+resourceRuntimeName()+" 运行状态，请检查访问权限后刷新。"
	case !running:
		res.HostVolume, res.HostDiskFreeMB = s.runtime.resourceHostDisk(sb)
		res.ProbeStatus, res.Note = "stopped", "沙箱已停止，启动后可查看资源。"
	default:
		res.measureGuest(ctx, s.runtime, sb, true)
	}
	res.evaluateAdmission()
	return res, nil
}

var errResourceOwner = errors.New("无法核实 " + resourceRuntimeName() + " 安装目录和注册身份，未采用资源数据，请核对安装位置后刷新。")

// Only injected, in-memory runtimes without a registry or a store have
// nothing to pin. Real guest commands always require a registered owner.
func (r *Runtime) hasResourceOwner() bool {
	return r.wslStore != nil || r.wslRegistrationsFn != nil || (r.scriptFn == nil && r.guestContextFn == nil)
}

// Callers check live status before this read. Observe the registration and
// directory on both sides of the one guest command, without issuing extra
// WSL commands during panel refreshes. Never adopt a replacement by name.
func (r *Runtime) resourceScript(ctx context.Context, sb *Sandbox, script string) (string, wslPlacement, error) {
	if sb.webOnly() {
		return "", wslPlacement{}, errFullSandboxRequired
	}
	if !r.hasResourceOwner() {
		out, err := r.ScriptContext(ctx, sb, script)
		return out, wslPlacement{}, err
	}
	p, err := r.registeredPlacement(sb)
	if err != nil {
		return "", wslPlacement{}, errResourceOwner
	}
	out, err := r.ScriptContext(ctx, sb, script)
	if ctx.Err() != nil {
		return "", wslPlacement{}, ctx.Err()
	}
	after, e := r.registeredPlacement(sb)
	if e != nil || p != after {
		return "", wslPlacement{}, errResourceOwner
	}
	return out, p, err
}

func (res *SandboxResources) measureGuest(ctx context.Context, runtime *Runtime, sb *Sandbox, hostDisk bool) {
	out, p, err := runtime.resourceScript(ctx, sb, wslResourceProbe)
	if hostDisk && p.Root != "" && ctx.Err() == nil {
		res.HostVolume, res.HostDiskFreeMB = resourceHostDiskAt(sb, p)
	}
	switch {
	case errors.Is(err, errResourceOwner):
		res.ProbeStatus, res.Note = "unknown", errResourceOwner.Error()
	case err != nil || ctx.Err() != nil:
		res.ProbeStatus, res.Note = "failed", "无法读取沙箱资源，请稍后刷新。"
	case !res.acceptProbe(out):
		res.ProbeStatus, res.Note = "incomplete", "资源数据不完整或无效，请刷新重试。"
	default:
		res.ProbeStatus, res.Note = "available", res.ConfiguredNote
		res.ActualAvailable = true
	}
}
