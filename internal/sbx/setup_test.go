package sbx

import (
	"archive/zip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testPaths(t *testing.T) Paths {
	t.Helper()
	t.Setenv("LEE_SANDBOX_ROOTFS", "")
	t.Setenv("LEE_SANDBOX_SINGBOX", "")
	t.Setenv("LEE_SANDBOX_GUESTD", "")
	// No Code Sandbox install is proposed unless a test makes one.
	t.Setenv("LOCALAPPDATA", t.TempDir())
	return Paths{Local: t.TempDir(), Roaming: t.TempDir()}
}

func TestCheckSetupReportsSources(t *testing.T) {
	p := testPaths(t)
	st := CheckSetup(p)
	if st.Ready || len(st.Missing) != 4 {
		t.Fatalf("fresh status = %+v", st)
	}
	if st.CodeSandbox != nil && st.CodeSandbox.Root != CodeSandboxRoot() {
		t.Errorf("code sandbox root = %v", st.CodeSandbox)
	}

	// The environment names the files explicitly: source "env".
	rootfs := filepath.Join(t.TempDir(), "any-name")
	if err := os.WriteFile(rootfs, tarBytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	singbox := filepath.Join(t.TempDir(), "core.exe")
	if err := os.WriteFile(singbox, []byte("MZcore"), 0o755); err != nil {
		t.Fatal(err)
	}
	guestd := filepath.Join(t.TempDir(), "agent")
	if err := os.WriteFile(guestd, []byte("\x7fELFagent"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LEE_SANDBOX_ROOTFS", rootfs)
	t.Setenv("LEE_SANDBOX_SINGBOX", singbox)
	t.Setenv("LEE_SANDBOX_GUESTD", guestd)
	st = CheckSetup(p)
	byKey := map[string]SetupItem{}
	for _, it := range st.Items {
		byKey[it.Key] = it
	}
	for key, want := range map[string]string{
		SetupRootfs: rootfs, SetupSingBox: singbox, SetupGuestAgent: guestd,
	} {
		if it := byKey[key]; !it.Present || it.Path != want || it.Source != SetupSourceEnv {
			t.Errorf("%s = %+v, want %s from env", key, it, want)
		}
	}
	if it := byKey[SetupBrowserEngine]; it.Present {
		t.Errorf("browser engine = %+v, want missing", it)
	}
	if len(st.Missing) != 1 || st.Missing[0] != SetupBrowserEngine || !st.Ready {
		t.Errorf("missing = %v", st.Missing)
	}

	// An installed engine under the data root is found by FindEngine.
	exe := filepath.Join(p.BrowserEnginesDir(), "fingerprint-chromium", "148.0.7778.215", "chrome-win", "chrome.exe")
	if err := os.MkdirAll(filepath.Dir(exe), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exe, []byte("MZchrome"), 0o755); err != nil {
		t.Fatal(err)
	}
	st = CheckSetup(p)
	if !st.Ready || len(st.Missing) != 0 {
		t.Errorf("status with everything = missing %v", st.Missing)
	}
	for _, it := range st.Items {
		if it.Key == SetupBrowserEngine && (it.Path != exe || it.Source != SetupSourceData) {
			t.Errorf("engine item = %+v", it)
		}
	}
}

func TestApplySetupInstallsEngineZipAndFolder(t *testing.T) {
	p := testPaths(t)

	// A zip with one top-level directory: the version is that directory's name.
	zipPath := filepath.Join(t.TempDir(), "chromium-148.0.7778.215.zip")
	if err := writeEngineZip(t, zipPath, "148.0.7778.215/chrome-win/chrome.exe"); err != nil {
		t.Fatal(err)
	}
	st, err := ApplySetup(p, SetupRequest{BrowserEngine: zipPath})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := FindEngine(p)
	if err != nil {
		t.Fatalf("FindEngine after zip: %v", err)
	}
	if engine.Version != "148.0.7778.215" || filepath.Base(engine.Exe) != "chrome.exe" {
		t.Errorf("engine = %+v", engine)
	}
	if !st.Items[3].Present {
		t.Errorf("status after zip = %+v", st.Items[3])
	}

	// A folder is copied as it is under the requested version.
	folder := installTestEngine(t, filepath.Join(t.TempDir(), "engine-folder"), "149.0.1.0")
	if _, err := ApplySetup(p, SetupRequest{BrowserEngine: folder, BrowserVersion: "149.0.1.0"}); err != nil {
		t.Fatal(err)
	}
	engine, err = FindEngine(p)
	if err != nil || engine.Version != "149.0.1.0" || !strings.HasPrefix(engine.Exe, filepath.Join(p.BrowserEnginesDir(), "fingerprint-chromium", "149.0.1.0")) {
		t.Errorf("engine after folder = %+v, %v", engine, err)
	}

	// Sources without chrome.exe, wrong archives and bad names are refused.
	empty := filepath.Join(t.TempDir(), "empty.zip")
	if err := writeEngineZip(t, empty, "readme.txt"); err != nil {
		t.Fatal(err)
	}
	notPE := filepath.Join(t.TempDir(), "sing-box.exe")
	if err := os.WriteFile(notPE, []byte("not a program"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		req  SetupRequest
		want string
	}{
		{SetupRequest{BrowserEngine: empty}, "chrome.exe"},
		{SetupRequest{BrowserEngine: filepath.Join(t.TempDir(), "nope.zip")}, "zip"},
		{SetupRequest{BrowserEngine: zipPath, BrowserVersion: `a\b`}, "版本目录名"},
		{SetupRequest{SingBox: zipPath}, ".exe"},
		{SetupRequest{SingBox: empty}, ".exe"},
		{SetupRequest{SingBox: notPE}, "文件类型"},
		{SetupRequest{GuestAgent: zipPath}, "Linux 可执行文件"},
		{SetupRequest{Rootfs: zipPath}, ".tar"},
		{SetupRequest{Rootfs: filepath.Join(t.TempDir(), "x.tar")}, "不存在"},
		{SetupRequest{UseCodeSandbox: true}, "本机组件"},
	} {
		if _, err := ApplySetup(p, c.req); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("ApplySetup(%+v) error = %v, want it to contain %q", c.req, err, c.want)
		}
	}
	// A zip whose entries escape the target is not extracted outside it.
	evil := filepath.Join(t.TempDir(), "evil.zip")
	if err := writeEngineZip(t, evil, "../../chrome.exe", "148.0.0.0/chrome.exe"); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplySetup(p, SetupRequest{BrowserEngine: evil}); err == nil {
		t.Fatal("accepted an archive containing a path traversal")
	}
	if eng, err := FindEngine(p); err != nil || eng.Version != "149.0.1.0" {
		t.Fatal("last good installation lost after rejected archive")
	}
	if _, err := os.Stat(filepath.Join(p.BrowserEnginesDir(), "chrome.exe")); err == nil {
		t.Error("an escaping entry was extracted outside the version directory")
	}
}

func writeEngineZip(t *testing.T, path string, names ...string) error {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	zw := zip.NewWriter(f)
	for _, name := range names {
		w, err := zw.Create(name)
		if err != nil {
			return err
		}
		if _, err := w.Write([]byte("MZ" + name)); err != nil {
			return err
		}
	}
	return zw.Close()
}

func TestDetectCodeSandboxUsesLocalAppData(t *testing.T) {
	p := testPaths(t)
	root := t.TempDir()
	t.Setenv("LOCALAPPDATA", filepath.Join(root, "Local"))
	cs := DetectCodeSandbox()
	if cs != nil {
		t.Fatalf("detect without an install = %+v", cs)
	}
	app := filepath.Join(CodeSandboxRoot(), "App", "0.4.14-abc", "runtime-assets")
	if err := os.MkdirAll(app, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(app, "sing-box-windows-amd64.exe"), []byte("MZsingbox"), 0o755); err != nil {
		t.Fatal(err)
	}
	installTestEngine(t, filepath.Join(CodeSandboxRoot(), "browser-engines", "fingerprint-chromium"), "148.0.7778.215")
	if err := os.MkdirAll(filepath.Join(CodeSandboxRoot(), "rootfs", "amd64"), 0o755); err != nil {
		t.Fatal(err)
	}
	tar := filepath.Join(CodeSandboxRoot(), "rootfs", "amd64", "3c554dd5ea7b-rootfs-linux-amd64.tar")
	if err := os.WriteFile(tar, tarBytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	cs = DetectCodeSandbox()
	if cs == nil {
		t.Fatal("detect = nil")
	}
	if cs.Root != CodeSandboxRoot() || cs.Rootfs != tar || cs.SingBox != filepath.Join(app, "sing-box-windows-amd64.exe") ||
		cs.BrowserEngine != "" {
		t.Errorf("detect = %+v", cs)
	}

	// The proposed files install through ApplySetup in one step.
	agent := filepath.Join(t.TempDir(), "guestd-linux-amd64")
	if err := os.WriteFile(agent, []byte("\x7fELFagent"), 0o755); err != nil {
		t.Fatal(err)
	}
	st, err := ApplySetup(p, SetupRequest{UseCodeSandbox: true, GuestAgent: agent})
	if err != nil {
		t.Fatal(err)
	}
	if !st.Ready || len(st.Missing) != 1 || st.Missing[0] != SetupBrowserEngine {
		t.Errorf("status after using Code Sandbox = missing %v", st.Missing)
	}
	if !fileExists(filepath.Join(p.RootfsDir(), "3c554dd5ea7b-rootfs-linux-amd64.tar")) ||
		!fileExists(filepath.Join(p.HostToolsDir(), "sing-box.exe")) || !fileExists(p.GuestAgentPath()) {
		t.Errorf("files were not copied into %s", p.Local)
	}
	if eng, err := FindEngine(p); err == nil || eng != nil {
		t.Errorf("unexpected external engine = %+v, %v", eng, err)
	}
	// The source is copied, not moved.
	if !fileExists(tar) || !fileExists(cs.SingBox) {
		t.Error("the Code Sandbox files were moved instead of copied")
	}
}

func TestBundledAssetIsFoundNextToProgram(t *testing.T) {
	p := testPaths(t)
	if path, _, ok := findGuestAgent(p); ok {
		t.Errorf("guest agent found without one: %s", path)
	}
	if _, err := ProxyCore(p); err == nil {
		t.Error("sing-box found without one")
	}
	// A release ships the files next to the program under runtime-assets.
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "runtime-assets"), 0o755); err != nil {
		t.Fatal(err)
	}
	agent := filepath.Join(dir, "runtime-assets", "guestd-linux-amd64")
	if err := os.WriteFile(agent, []byte("\x7fELFagent"), 0o755); err != nil {
		t.Fatal(err)
	}
	core := filepath.Join(dir, "runtime-assets", "sing-box-windows-amd64.exe")
	if err := os.WriteFile(core, []byte("MZcore"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := bundledAssetIn(dir, "missing", "guestd-linux-amd64"); got != agent {
		t.Errorf("bundledAssetIn = %q, want %q", got, agent)
	}
	if got := bundledAssetIn(dir, "sing-box-windows-amd64.exe", "sing-box.exe"); got != core {
		t.Errorf("bundledAssetIn = %q, want %q", got, core)
	}
	if got := bundledAssetIn(t.TempDir(), "guestd-linux-amd64"); got != "" {
		t.Errorf("found without runtime-assets: %q", got)
	}
	// A directory named like the file is not taken for it.
	if err := os.MkdirAll(filepath.Join(dir, "runtime-assets", "sing-box.exe"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := bundledAssetIn(dir, "sing-box.exe"); got != "" {
		t.Errorf("directory taken for a file: %q", got)
	}
}
