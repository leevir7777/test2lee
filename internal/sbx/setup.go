package sbx

// setup.go is the first-run setup: it reports which of the files the runtime
// needs are on the host and where they came from, finds what an existing Code
// Sandbox install could lend, and copies user-chosen files into the standard
// layout. It only ever writes under the LeeSandbox data root and never deletes
// anything outside it.

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// The four items of the setup, as the API names them.
const (
	SetupRootfs        = "rootfs"
	SetupSingBox       = "sing_box"
	SetupGuestAgent    = "guest_agent"
	SetupBrowserEngine = "browser_engine"
)

// Where an item was found.
const (
	SetupSourceEnv     = "env"     // LEE_SANDBOX_* variable
	SetupSourceData    = "data"    // the LeeSandbox data root
	SetupSourceBundled = "bundled" // runtime-assets next to the program
)

// SetupItem is one file the runtime needs: whether it is there, where it is
// and where ApplySetup would put it.
type SetupItem struct {
	Key     string `json:"key"`
	Label   string `json:"label"`
	Present bool   `json:"present"`
	Path    string `json:"path"`
	Source  string `json:"source"`
	Target  string `json:"target"`
	Help    string `json:"help"`
}

// CodeSandboxInstall is an existing Code Sandbox 0.4.14 install whose rootfs,
// proxy core and browser engine can be copied from. Paths are empty for what
// that install does not have.
type CodeSandboxInstall struct {
	Root          string `json:"root"`
	Rootfs        string `json:"rootfs"`
	SingBox       string `json:"sing_box"`
	BrowserEngine string `json:"browser_engine"`
}

// SetupStatus is the answer of GET /api/setup: the items, whether the
// workbench can run, and what Code Sandbox could lend.
type SetupStatus struct {
	Ready       bool                `json:"ready"`
	Missing     []string            `json:"missing"`
	Items       []SetupItem         `json:"items"`
	CodeSandbox *CodeSandboxInstall `json:"code_sandbox"`
}

// SetupRequest is the body of POST /api/setup: a path for each item the user
// wants installed now, and whether the Code Sandbox paths should fill the ones
// left empty.
type SetupRequest struct {
	Rootfs        string `json:"rootfs"`
	SingBox       string `json:"sing_box"`
	GuestAgent    string `json:"guest_agent"`
	BrowserEngine string `json:"browser_engine"`
	// BrowserVersion names the directory the engine is installed under; by
	// default it is taken from the zip or folder name.
	BrowserVersion string `json:"browser_version"`
	UseCodeSandbox bool   `json:"use_code_sandbox"`
}

// SetupStatus reports which items are present and where from.
func CheckSetup(p Paths) SetupStatus {
	st := SetupStatus{Missing: []string{}, Items: []SetupItem{}}
	items := []SetupItem{
		{Key: SetupRootfs, Label: "rootfs", Target: p.RootfsDir() + string(filepath.Separator) + "<name>.tar",
			Help: "新建沙箱时导入的 Linux 根文件系统（.tar 或 .tar.gz）"},
		{Key: SetupSingBox, Label: "sing-box", Target: filepath.Join(p.HostToolsDir(), "sing-box.exe"),
			Help: "宿主代理核心 sing-box（Windows amd64 的 .exe）"},
		{Key: SetupGuestAgent, Label: "Guest Agent", Target: p.GuestAgentPath(),
			Help: "在沙箱内运行的 guestd（Linux amd64 可执行文件），发行包的 runtime-assets 目录里有"},
		{Key: SetupBrowserEngine, Label: "指纹浏览器", Target: filepath.Join(p.BrowserEnginesDir(), "fingerprint-chromium") + string(filepath.Separator) + "<version>",
			Help: "fingerprint-chromium 浏览器引擎：一个 zip 压缩包，或包含 chrome.exe 的文件夹"},
	}
	for i := range items {
		it := &items[i]
		switch it.Key {
		case SetupRootfs:
			if usesLima {
				it.Label = "Ubuntu 24.04"
				it.Target = ""
				it.Help = "首次启动时自动下载并校验系统镜像"
				it.Present = limaInstalled().Usable
				it.Source = SetupSourceBundled
				break
			}
			if path, err := p.Rootfs(); err == nil {
				if complete, _ := inspectRootfsTar(path); complete {
					it.Present, it.Path = true, path
					if strings.TrimSpace(os.Getenv("LEE_SANDBOX_ROOTFS")) != "" {
						it.Source = SetupSourceEnv
					} else {
						it.Source = SetupSourceData
					}
				} else {
					it.Target = path
					it.Help = "现有 rootfs 文件不完整（缺少 /bin/sh 或 /etc/passwd），请重新在线下载，或在下方指定其它 rootfs 文件"
				}
			}
		case SetupSingBox:
			if usesLima {
				it.Target = ""
				it.Help = "应用内置的 macOS 代理组件"
			}
			if path, err := ProxyCore(p); err == nil {
				it.Present, it.Path = true, path
				switch {
				case strings.TrimSpace(os.Getenv("LEE_SANDBOX_SINGBOX")) != "":
					it.Source = SetupSourceEnv
				case strings.HasPrefix(strings.ToLower(path), strings.ToLower(p.HostToolsDir())):
					it.Source = SetupSourceData
				default:
					it.Source = SetupSourceBundled
				}
			}
		case SetupGuestAgent:
			if usesLima {
				it.Help = "沙箱内的 Linux 服务"
			}
			if path, source, ok := findGuestAgent(p); ok && (!limaARMGuest || checkLimaARMGuestFile(path) == nil) {
				it.Present, it.Path, it.Source = true, path, source
			}
		case SetupBrowserEngine:
			if engine, err := FindEngine(p); err == nil {
				it.Present, it.Path, it.Source = true, engine.Exe, SetupSourceData
			}
		}
		if !it.Present {
			st.Missing = append(st.Missing, it.Key)
		}
		st.Items = append(st.Items, *it)
	}
	// The browser is optional. Keep it in Missing for on-demand installation.
	st.Ready = len(st.Missing) == 0 || len(st.Missing) == 1 && st.Missing[0] == SetupBrowserEngine
	if cs := DetectCodeSandbox(); cs != nil {
		st.CodeSandbox = cs
	}
	return st
}

// CodeSandboxRoot is where Code Sandbox keeps its data: %LOCALAPPDATA%\CodeSandbox.
func CodeSandboxRoot() string {
	local := os.Getenv("LOCALAPPDATA")
	if local == "" {
		return ""
	}
	return filepath.Join(local, "CodeSandbox")
}

// DetectCodeSandbox finds an existing Code Sandbox install and the files of it
// Lee Sandbox can use: the newest rootfs tar, the proxy core of the newest App
// version. It returns nil when
// there is no such install.
func DetectCodeSandbox() *CodeSandboxInstall {
	root := CodeSandboxRoot()
	if root == "" {
		return nil
	}
	if st, err := os.Stat(root); err != nil || !st.IsDir() {
		return nil
	}
	cs := &CodeSandboxInstall{Root: root}
	if tar := newestFile(filepath.Join(root, "rootfs", "amd64"), ".tar", ".tar.gz"); tar != "" {
		cs.Rootfs = tar
	}
	if app := newestDir(filepath.Join(root, "App")); app != "" {
		for _, name := range []string{"sing-box-windows-amd64.exe", "sing-box.exe"} {
			if c := filepath.Join(app, "runtime-assets", name); fileExists(c) {
				cs.SingBox = c
				break
			}
		}
	}
	// Never propose an engine from a different product.
	if cs.Rootfs == "" && cs.SingBox == "" {
		return nil
	}
	return cs
}

// ApplySetup installs the files the request names into the standard layout and
// returns the status afterwards. Every source is checked before anything is
// copied; a missing or wrong file fails the whole request.
func ApplySetup(p Paths, req SetupRequest) (SetupStatus, error) {
	if req.UseCodeSandbox {
		cs := DetectCodeSandbox()
		if cs == nil {
			return SetupStatus{}, errors.New("没有找到可用的本机组件")
		}
		if req.Rootfs == "" {
			req.Rootfs = cs.Rootfs
		}
		if req.SingBox == "" {
			req.SingBox = cs.SingBox
		}
	}
	req.Rootfs = strings.TrimSpace(req.Rootfs)
	req.SingBox = strings.TrimSpace(req.SingBox)
	req.GuestAgent = strings.TrimSpace(req.GuestAgent)
	req.BrowserEngine = strings.TrimSpace(req.BrowserEngine)
	req.BrowserVersion = strings.TrimSpace(req.BrowserVersion)

	// Validation first: nothing is copied when one source is wrong.
	if req.Rootfs != "" {
		if err := checkTar(req.Rootfs); err != nil {
			return SetupStatus{}, fmt.Errorf("rootfs %s：%w", req.Rootfs, err)
		}
	}
	if req.SingBox != "" {
		if !strings.EqualFold(filepath.Ext(req.SingBox), ".exe") {
			return SetupStatus{}, fmt.Errorf("sing-box %s：不是 .exe 文件", req.SingBox)
		}
		if err := checkMagic(req.SingBox, "MZ"); err != nil {
			return SetupStatus{}, fmt.Errorf("sing-box %s：%w", req.SingBox, err)
		}
	}
	if req.GuestAgent != "" {
		if limaARMGuest {
			if err := checkLimaARMGuestFile(req.GuestAgent); err != nil {
				return SetupStatus{}, err
			}
		} else if err := checkMagic(req.GuestAgent, "\x7fELF"); err != nil {
			return SetupStatus{}, fmt.Errorf("guest agent %s：不是 Linux 可执行文件（%w）", req.GuestAgent, err)
		}
	}
	var version string
	if req.BrowserEngine != "" {
		var err error
		version, err = engineVersion(req.BrowserEngine, req.BrowserVersion)
		if err != nil {
			return SetupStatus{}, fmt.Errorf("浏览器引擎 %s：%w", req.BrowserEngine, err)
		}
	}

	if req.Rootfs != "" {
		if err := copyFile(req.Rootfs, filepath.Join(p.RootfsDir(), filepath.Base(req.Rootfs))); err != nil {
			return SetupStatus{}, fmt.Errorf("安装 rootfs：%w", err)
		}
	}
	if req.SingBox != "" {
		if err := copyFile(req.SingBox, filepath.Join(p.HostToolsDir(), "sing-box.exe")); err != nil {
			return SetupStatus{}, fmt.Errorf("安装 sing-box：%w", err)
		}
	}
	if req.GuestAgent != "" {
		if err := copyFile(req.GuestAgent, p.GuestAgentPath()); err != nil {
			return SetupStatus{}, fmt.Errorf("安装 guest agent：%w", err)
		}
	}
	if req.BrowserEngine != "" {
		if err := installEngine(p, req.BrowserEngine, version); err != nil {
			return SetupStatus{}, fmt.Errorf("安装浏览器引擎：%w", err)
		}
	}
	return CheckSetup(p), nil
}

// installEngine unpacks a browser engine zip or folder under
// browser-engines/fingerprint-chromium/<version>/.
func installEngine(p Paths, source, version string) error {
	return installBrowserPackage(p, source, version, false)
}

func installBrowserPackage(p Paths, source, version string, managed bool) error {
	root := p.BrowserEnginesDir()
	if !independentBrowserPath(root) {
		return errors.New("请使用独立的浏览器目录，不支持链接或目录联接")
	}
	unlock, err := engineInventoryLock(p)
	if err != nil {
		return err
	}
	defer unlock()
	if version == "" || !filepath.IsLocal(version) || filepath.Base(version) != version || strings.Trim(version, " .") != version || strings.ContainsAny(version, "/\\:") {
		return errors.New("浏览器版本目录无效")
	}
	if e := os.MkdirAll(root, 0755); e != nil {
		return e
	}
	target := filepath.Join(root, "fingerprint-chromium", version)
	if managed {
		// Never replace a whole version tree containing another product's launcher.
		target = filepath.Join(target, "Lee-Chromium")
	}
	if !independentBrowserPath(target) {
		return errors.New("浏览器路径指向其他目录，已取消安装")
	}
	if e := os.MkdirAll(filepath.Dir(target), 0755); e != nil {
		return e
	}
	stage, e := os.MkdirTemp(filepath.Dir(root), ".lee-browser-stage-")
	if e != nil {
		return e
	}
	keep := false
	defer func() {
		if !keep {
			_ = os.RemoveAll(stage)
		}
	}()
	next := filepath.Join(stage, "next")
	if e = unpackIndependentBrowser(source, next); e != nil {
		return e
	}
	exe, err := independentPackageExe(next)
	if err != nil {
		return err
	}
	if managed {
		if err := checkBrowserLaunchEngine(&Engine{Exe: exe, Version: version}); err != nil {
			return err
		}
		next = filepath.Dir(exe)
	} else if actual := nativeBrowserVersion(exe); actual != "" && !browserVersionMatches(version, actual) {
		return errors.New("安装包内的浏览器版本与所选版本不一致")
	}
	backup := filepath.Join(stage, "previous")
	if st, err := os.Lstat(target); err == nil {
		if !st.IsDir() || st.Mode()&os.ModeSymlink != 0 || !independentBrowserPath(target) {
			return errors.New("浏览器目录异常")
		}
		if _, err := independentPackageExe(target); err != nil {
			return fmt.Errorf("原目录不属于单一的独立浏览器，已保留原文件：%w", err)
		}
		if err = os.Rename(target, backup); err != nil {
			return fmt.Errorf("请先关闭正在使用该版本的浏览器，再重试：%w", err)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.Rename(next, target); err != nil {
		if _, exists := os.Stat(backup); exists == nil {
			if restore := os.Rename(backup, target); restore != nil {
				keep = true
				return fmt.Errorf("浏览器恢复失败，原目录保留在 %s：%w", backup, restore)
			}
		}
		return err
	}
	return nil
}

func externalBrowserMarker(name string) bool {
	switch strings.ToLower(filepath.Base(name)) {
	case "chrome.exe.codesandbox-launcher.json", "code-sandbox-startup-health.json", "chrome.engine.exe":
		return true
	}
	return false
}

func independentPackageExe(root string) (string, error) {
	var exe string
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if link, e := isReparsePoint(path); e != nil || link || externalBrowserMarker(d.Name()) {
			return errors.New("浏览器目录含其他启动器或链接")
		}
		if strings.EqualFold(d.Name(), "chrome.exe") {
			if exe != "" || browserBinary(path) == "" {
				return errors.New("请安装只包含一个独立 Chromium 的安装包")
			}
			exe = path
		}
		return nil
	})
	if err == nil && exe == "" {
		err = errors.New("请安装独立 Chromium，未找到可用的浏览器程序")
	}
	return exe, err
}

func unpackIndependentBrowser(source, target string) error {
	rejected := errors.New("请选择独立 Chromium 安装包，该目录含有第三方启动器或不支持的链接")

	if st, err := os.Stat(source); err == nil && st.IsDir() {
		abs, e := filepath.Abs(source)
		if e != nil {
			return e
		}
		dest, e := filepath.Abs(target)
		if e != nil {
			return e
		}
		if rel, e := filepath.Rel(abs, dest); e == nil && filepath.IsLocal(rel) {
			return rejected
		}
		if e := filepath.WalkDir(source, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if linked, e := isReparsePoint(path); e != nil || linked || externalBrowserMarker(path) || d.Type()&os.ModeSymlink != 0 {
				return rejected
			}
			return nil
		}); e != nil {
			return e
		}
		if err := copyTree(source, target); err != nil {
			return err
		}
		if findFile(target, "chrome.exe") == "" {
			return fmt.Errorf("%s 里没有 chrome.exe", source)
		}
		return nil
	}
	r, err := zip.OpenReader(source)
	if err != nil {
		return fmt.Errorf("不是 zip 压缩包或文件夹：%w", err)
	}
	defer r.Close()
	hasExe := false
	for _, f := range r.File {
		if externalBrowserMarker(f.Name) || f.Mode()&os.ModeSymlink != 0 || !filepath.IsLocal(filepath.FromSlash(f.Name)) {
			return rejected
		}
		if strings.EqualFold(filepath.Base(f.Name), "chrome.exe") {
			hasExe = true
		}
	}
	if !hasExe {
		return fmt.Errorf("%s 里没有 chrome.exe", source)
	}
	if err := os.MkdirAll(target, 0o755); err != nil {
		return err
	}
	for _, f := range r.File {
		name := filepath.FromSlash(f.Name)
		if name == "" || filepath.IsAbs(name) || strings.Contains(name, "..") {
			continue
		}
		dst := filepath.Join(target, name)
		if strings.HasSuffix(f.Name, "/") {
			if err := os.MkdirAll(dst, 0o755); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		if err := extractZipFile(f, dst); err != nil {
			return err
		}
	}
	return nil
}

// engineVersion returns the directory name the engine is installed under.
func engineVersion(source, requested string) (string, error) {
	if requested != "" {
		if strings.ContainsAny(requested, `/\:*?"<>|`) {
			return "", errors.New("版本目录名不能包含路径分隔符")
		}
		return requested, nil
	}
	if st, err := os.Stat(source); err == nil && st.IsDir() {
		return versionName(filepath.Base(source)), nil
	}
	r, err := zip.OpenReader(source)
	if err != nil {
		return "", fmt.Errorf("不是 zip 压缩包或文件夹：%w", err)
	}
	defer r.Close()
	// A zip with one top-level directory keeps that directory's name.
	top := ""
	for _, f := range r.File {
		name := strings.TrimSuffix(filepath.ToSlash(f.Name), "/")
		if i := strings.Index(name, "/"); i >= 0 {
			name = name[:i]
		}
		if top == "" {
			top = name
		} else if top != name {
			top = ""
			break
		}
	}
	if top != "" {
		return versionName(top), nil
	}
	return versionName(strings.TrimSuffix(filepath.Base(source), ".zip")), nil
}

// versionName keeps a name that looks like a version and otherwise falls back
// to a fixed directory, so the engine's version never becomes an odd name.
func versionName(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return "imported"
	}
	if c := name[0]; c >= '0' && c <= '9' {
		return name
	}
	return "imported"
}

func extractZipFile(f *zip.File, dst string) error {
	rc, err := f.Open()
	if err != nil {
		return err
	}
	defer rc.Close()
	data, err := io.ReadAll(rc)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, data, 0o755)
}

// checkTar validates a user-selected image before copying anything to the cache.
func checkTar(path string) error {
	st, err := os.Stat(path)
	if err != nil || !st.Mode().IsRegular() {
		return fmt.Errorf("文件不存在：%w", os.ErrNotExist)
	}
	lower := strings.ToLower(path)
	if !strings.HasSuffix(lower, ".tar.gz") && !strings.HasSuffix(lower, ".tgz") && !strings.HasSuffix(lower, ".tar") {
		return errors.New("不是 .tar 或 .tar.gz 文件")
	}
	_, _, err = verifyRootfs(context.Background(), path, false)
	return err
}

// checkMagic reports whether the file starts with the magic bytes kind names.
func checkMagic(path, magic string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	buf := make([]byte, 512)
	n, _ := io.ReadFull(f, buf)
	data := buf[:n]
	switch magic {
	case "MZ":
		if len(data) >= 2 && bytes.Equal(data[:2], []byte("MZ")) {
			return nil
		}
	case "\x7fELF":
		if len(data) >= 4 && bytes.Equal(data[:4], []byte("\x7fELF")) {
			return nil
		}
	case "ustar":
		// tar magic is at offset 257; a gzip file carries its own magic.
		if len(data) >= 2 && bytes.Equal(data[:2], []byte{0x1f, 0x8b}) {
			return nil
		}
		if len(data) >= 262 && bytes.Contains(data[257:262], []byte("ustar")) {
			return nil
		}
	}
	return fmt.Errorf("不是预期的文件类型")
}

func copyFile(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

// copyTree copies a directory recursively.
func copyTree(src, dst string) error {
	return filepath.WalkDir(src, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		return copyFile(path, target)
	})
}

// newestFile returns the most recently written file with one of the
// extensions in dir, or "" when there is none.
func newestFile(dir string, extensions ...string) string {
	entries, _ := os.ReadDir(dir)
	sort.Slice(entries, func(i, j int) bool {
		a, _ := entries[i].Info()
		b, _ := entries[j].Info()
		if a != nil && b != nil && a.ModTime() != b.ModTime() {
			return a.ModTime().After(b.ModTime())
		}
		return entries[i].Name() > entries[j].Name()
	})
	for _, m := range entries {
		if m.IsDir() {
			continue
		}
		lower := strings.ToLower(m.Name())
		for _, ext := range extensions {
			if strings.HasSuffix(lower, ext) {
				return filepath.Join(dir, m.Name())
			}
		}
	}
	return ""
}

// newestDir returns the most recently written directory in dir, or "".
func newestDir(dir string) string {
	entries, _ := os.ReadDir(dir)
	sort.Slice(entries, func(i, j int) bool {
		a, _ := entries[i].Info()
		b, _ := entries[j].Info()
		if a != nil && b != nil && a.ModTime() != b.ModTime() {
			return a.ModTime().After(b.ModTime())
		}
		return entries[i].Name() > entries[j].Name()
	})
	for _, e := range entries {
		if e.IsDir() {
			return filepath.Join(dir, e.Name())
		}
	}
	return ""
}

func fileExists(path string) bool {
	st, err := os.Stat(path)
	return err == nil && !st.IsDir()
}
