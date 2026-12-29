package sbx

import (
	"debug/buildinfo"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Reserved for explicit rejection of legacy worker invocations.
const BrowserLocaleWorker = "browser-locale-worker"
const browserLocaleFile = "browser-locale.json"

type browserLocaleRequest struct {
	PID     int
	Created int64
	Debug   int
	Exe     string
	Want    browserLaunchExpectation
	Pages   []string
}

type browserLocaleOwner struct {
	BrowserPID, WorkerPID         int
	BrowserCreated, WorkerCreated int64
	Debug                         int
}

func safeBrowserStartPage(raw string) bool {
	if !isSafeBookmarkURL(raw) || len(raw) > 8192 || strings.ContainsAny(raw, "\\ \t\r\n") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Opaque != "" || strings.HasSuffix(u.Host, ":") {
		return false
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		return err == nil && n > 0 && n <= 65535
	}
	return true
}

// LaunchURLs are navigation intents, never Chromium process arguments. The
// only startup document is blank, even if establishing CDP fails.
func prepareBrowserLaunch(args []string, ports Ports, workDir string) ([]string, browserLocaleRequest, error) {
	req := browserLocaleRequest{Debug: ports.Debug}
	var flags []string
	if reason := browserSwitchConflict(args); reason != "" {
		return nil, req, errors.New(reason)
	}
	for _, arg := range args {
		switch {
		case strings.HasPrefix(arg, "--") && arg != "--" && !strings.HasPrefix(arg, "--="):
			flags = append(flags, arg)
		case arg == "about:blank":
		case safeBrowserStartPage(arg) && len(req.Pages) < 16:
			req.Pages = append(req.Pages, arg)
		default:
			return nil, req, errors.New("浏览器启动网址无效，仅允许无账号信息的 HTTP 或 HTTPS 网址")
		}
	}
	m := browserFlagValues(flags)
	if _, provided := m["remote-debugging-io-pipes"]; provided || !managedBrowserFlags(m, workDir, browserExtensionsExpected(workDir)) {
		return nil, req, errors.New("浏览器网络隔离设置或扩展路径异常，未启动")
	}
	req.Want = browserLaunchExpectation{
		ProfileDir: filepath.Join(workDir, "fingerprint-profile"),
		ProxyURL:   fmt.Sprintf("socks5://127.0.0.1:%d", ports.BrowserSocks),
		Lang:       m["lang"],
		AcceptLang: m["accept-lang"],
		Timezone:   m["fingerprint-timezone"],
		Seed:       m["fingerprint"],
	}
	if ports.Debug <= 0 || ports.Debug > 65535 || ports.BrowserSocks <= 0 || ports.BrowserSocks > 65535 ||
		!containsString(flags, "--remote-debugging-pipe") ||
		!sameBrowserProfilePath(req.Want.ProfileDir, m["user-data-dir"]) || m["proxy-server"] != req.Want.ProxyURL ||
		m["proxy-bypass-list"] != browserProxyBypassList || req.Want.Lang == "" || req.Want.AcceptLang == "" || req.Want.Seed == "" {
		return nil, req, errors.New("浏览器启动参数缺失或与沙箱的资料目录、端口、代理不一致")
	}
	if req.Want.Timezone != "" {
		if _, err := time.LoadLocation(req.Want.Timezone); err != nil {
			return nil, req, errors.New("无法识别沙箱时区，请检查时区设置")
		}
	}
	return append(flags, "about:blank"), req, nil
}

// The native headless diagnostic has no extension directories. A managed
// installation must keep both extensions enabled, even if only one remains.
func browserExtensionsExpected(dir string) bool {
	for _, name := range []string{"fingerprint-guard-extension", "claude-session-login-extension", extensionStampFile} {
		if _, err := os.Lstat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			return true
		}
	}
	return false
}

func (r browserLocaleRequest) ownsPipe() bool { return r.control() != nil }

func (r browserLocaleRequest) verify() error {
	unverified := errors.New("无法核实此沙箱的浏览器进程、资料目录或私有连接，未加载启动页")
	control := r.control()
	if control == nil || browserBinary(r.Exe) == "" || !sameBrowserProfilePath(processExecutablePath(r.PID), r.Exe) {
		return unverified
	}
	if session, ok := processSessionID(r.PID); !ok {
		return unverified
	} else if current, ok := processSessionID(os.Getpid()); !ok || current != session {
		return unverified
	}
	workDir := filepath.Dir(r.Want.ProfileDir)
	id, created := browserRecord(workDir)
	if id != r.PID || created != r.Created/1000 || !sameBrowserProfilePath(filepath.Join(workDir, "fingerprint-profile"), r.Want.ProfileDir) {
		return unverified
	}
	line := rc7ProcessCommandLine(r.PID)
	flags := browserFlagValues(tokenizeBrowserCommandLine(line))
	if !containsString(tokenizeBrowserCommandLine(line), "--remote-debugging-pipe") || flags["remote-debugging-io-pipes"] != control.handles ||
		!managedBrowserFlags(flags, workDir, browserExtensionsExpected(workDir)) ||
		flags["proxy-bypass-list"] != browserProxyBypassList || r.Want.Lang == "" || r.Want.AcceptLang == "" ||
		r.Want.Seed == "" || !strings.HasPrefix(r.Want.ProxyURL, "socks5://127.0.0.1:") || !browserLaunchCompatible(line, r.Want) {
		return unverified
	}
	for _, page := range r.Pages {
		if !safeBrowserStartPage(page) {
			return errors.New("浏览器启动网址无效")
		}
	}
	return nil
}

// The first page came from our explicit about:blank. Additional tabs are
// created blank and addressed by target ID. Never navigate a restored page.
func (s *tzCDP) prepareBlankPage(target string) (string, error) {
	for until := time.Now().Add(3 * time.Second); time.Now().Before(until); time.Sleep(40 * time.Millisecond) {
		s.mu.Lock()
		var id string
		var page *tzPage
		for key, candidate := range s.pages {
			if candidate.kind != "page" || candidate.targetID == "" ||
				(target != "" && candidate.targetID != target) ||
				(candidate.initialURL != "" && candidate.initialURL != "about:blank") {
				continue
			}
			if page != nil {
				s.mu.Unlock()
				return "", errors.New("无法确认浏览器的初始空白页，已取消导航")
			}
			id, page = key, candidate
		}
		s.mu.Unlock()
		if page == nil {
			continue
		}
		if err := s.applyToSession(id, page); err != nil {
			return "", fmt.Errorf("启动页未接受浏览器语言或时区设置（%w）", err)
		}
		var info struct {
			TargetInfo struct{ TargetID, URL string }
		}
		raw := s.send("Target.getTargetInfo", map[string]any{"targetId": page.targetID})
		if json.Unmarshal(raw, &info) != nil || info.TargetInfo.TargetID != page.targetID {
			return "", errors.New("浏览器初始页面已关闭")
		}
		if info.TargetInfo.URL == "about:blank" {
			s.mu.Lock()
			active := !s.closed && s.pages[id] == page
			s.mu.Unlock()
			if !active {
				return "", errors.New("启动页会话已断开，未加载网址")
			}
			return id, nil
		}
		if info.TargetInfo.URL != "" {
			break
		}
	}
	return "", errors.New("未能确认浏览器初始空白页，已取消导航")
}

func (s *tzCDP) openStartPages(pages []string) error {
	return s.openObservedPages(pages, nil)
}

func (s *tzCDP) openObservedPages(pages []string, reports chan<- browserPageEvent) error {
	sessions := make([]string, len(pages))
	for i := range pages {
		var created struct{ TargetID string }
		if i > 0 {
			raw := s.send("Target.createTarget", map[string]any{"url": "about:blank", "background": true})
			if json.Unmarshal(raw, &created) != nil || created.TargetID == "" {
				return errors.New("未能创建浏览器启动页")
			}
		}
		id, err := s.prepareBlankPage(created.TargetID)
		if err != nil {
			return fmt.Errorf("第 %d 个启动页，%w", i+1, err)
		}
		sessions[i] = id
	}
	s.mu.Lock()
	valid := !s.closed
	for _, id := range sessions {
		valid = valid && s.pages[id] != nil
	}
	s.mu.Unlock()
	if !valid {
		return errors.New("浏览器启动页会话已变化，已取消导航")
	}
	for i, target := range pages {
		if reports != nil {
			if err := s.observeCheckNavigation(i, sessions[i], target, reports); err != nil {
				return err
			}
			continue
		}
		wait, err := s.enqueue(sessions[i], "Page.navigate", map[string]any{"url": target})
		if err != nil {
			return errors.New("浏览器启动页导航请求发送失败")
		}
		// Readiness means that settings were acknowledged and navigation was
		// requested. An external site's response is not a launch prerequisite.
		go wait()
	}
	return nil
}

// Only the two entry points of the same verified installation may reuse
// each other's worker. Starting a worker still requires the exact same binary.
func sameBrowserWorkerInstall(self, worker string) bool {
	if !filepath.IsAbs(self) || !filepath.IsAbs(worker) {
		return false
	}
	if sameBrowserProfilePath(self, worker) {
		return true
	}
	return verifiedBrowserPair(self, worker, nil)
}
func verifiedBrowserPair(self, worker string, prior *priorBrowserRelease) bool {
	if !filepath.IsAbs(self) || !filepath.IsAbs(worker) || strings.EqualFold(filepath.Base(self), filepath.Base(worker)) {
		return false
	}
	dir := filepath.Dir(self)
	if !sameBrowserProfilePath(dir, filepath.Dir(worker)) {
		return false
	}
	roles := map[string]string{"sandbox.exe": "cmd/sbx", "leesandbox.exe": "cmd/leesandbox"}
	for _, exe := range []string{self, worker} {
		if roles[strings.ToLower(filepath.Base(exe))] == "" {
			return false
		}
	}
	// Look for directory junctions explicitly. Comparing EvalSymlinks output
	// would also reject a normal Windows path containing a short 8.3 name.
	for path := dir; filepath.Dir(path) != path; path = filepath.Dir(path) {
		if reparse, err := isReparsePoint(path); err != nil || reparse {
			return false
		}
	}
	manifestPath := filepath.Join(dir, updateManifestName)
	for _, path := range []string{self, worker, manifestPath} {
		st, err := os.Lstat(path)
		if err != nil || !st.Mode().IsRegular() || st.Size() <= 0 {
			return false
		}
		if reparse, err := isReparsePoint(path); err != nil || reparse {
			return false
		}
		if path == manifestPath && st.Size() > 16<<20 {
			return false
		}
	}
	raw, err := os.ReadFile(manifestPath)
	var manifest updateReleaseManifest
	if err != nil || json.Unmarshal(raw, &manifest) != nil || manifest.Schema != 1 || manifest.GitCommit == "" {
		return false
	}
	if prior != nil {
		if !prior.matches(raw, manifest) {
			return false
		}
	} else if normalizeVersion(manifest.Version) != normalizeVersion(BuildVersion) || !strings.EqualFold(manifest.GitCommit, BuildCommit) {
		return false
	}
	var files []updateManifestFile
	for _, file := range manifest.Files {
		rel, err := safeZipRelativePath(file.Path)
		if err != nil {
			return false
		}
		if roles[strings.ToLower(rel)] != "" {
			files = append(files, file)
		}
	}
	if len(files) != 2 || verifyManifestFiles(dir, files, true) != nil {
		return false
	}
	for _, exe := range []string{self, worker} {
		info, err := buildinfo.ReadFile(exe)
		if err != nil || info.Path != "github.com/leevir7777/Lee-sandbox/"+roles[strings.ToLower(filepath.Base(exe))] {
			return false
		}
	}
	return true
}
