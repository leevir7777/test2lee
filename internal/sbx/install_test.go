package sbx

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"unicode/utf16"
)

// 造一个带 xattr PAX 记录和长文件名的 tar，模拟 rootfs 本体。
func xattrTarBytes(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	dir := &tar.Header{Name: "etc/", Typeflag: tar.TypeDir, Mode: 0o755}
	if err := tw.WriteHeader(dir); err != nil {
		t.Fatal(err)
	}
	longName := "usr/share/very/long/path/" + string(bytes.Repeat([]byte("a"), 120)) + ".txt"
	body := []byte("hello rootfs")
	hdr := &tar.Header{
		Name:     "etc/manifest.json",
		Typeflag: tar.TypeReg,
		Mode:     0o644,
		Size:     int64(len(body)),
		Format:   tar.FormatPAX,
		PAXRecords: map[string]string{
			"SCHILY.xattr.security.selinux": "system_u:object_r:etc_t:s0",
			"LIBARCHIVE.xattr.user.test":    "dmFsdWU=",
		},
	}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatal(err)
	}
	hdr2 := &tar.Header{Name: longName, Typeflag: tar.TypeReg, Mode: 0o600, Size: 3, Format: tar.FormatPAX}
	if err := tw.WriteHeader(hdr2); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte("abc")); err != nil {
		t.Fatal(err)
	}
	link := &tar.Header{Name: "etc/link.json", Typeflag: tar.TypeSymlink, Linkname: "manifest.json", Mode: 0o777}
	if err := tw.WriteHeader(link); err != nil {
		t.Fatal(err)
	}
	for name, info := range map[string]struct {
		mode int64
		data string
	}{
		"bin/sh":     {0o755, "#!/bin/sh\n"},
		"etc/passwd": {0o644, "root:x:0:0::/root:/bin/sh\n"},
	} {
		h := &tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: info.mode, Size: int64(len(info.data))}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(info.data)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func writeXattrTarGz(t *testing.T, path string) {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(xattrTarBytes(t)); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

// 模拟 Code Sandbox CDN 的真实打包层：外层 tar.gz 里只有 manifest.json、
// AppleDouble 垃圾条目和内层 rootfs-linux-amd64.tar。
func writeBundleTarGz(t *testing.T, path string) {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	add := func(name string, data []byte) {
		hdr := &tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(data))}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	add("._manifest.json", []byte("junk"))
	add("manifest.json", []byte(`{"format":"rootfs-bundle"}`))
	add("._rootfs-linux-amd64.tar", []byte("junk"))
	add("rootfs-linux-amd64.tar", append(xattrTarBytes(t), make([]byte, 2<<20)...))
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

// readTarFiles 把 tar 里的普通文件读成 map，并检查没有 xattr 记录残留。
func readTarFiles(t *testing.T, path string) map[string]string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	tr := tar.NewReader(f)
	got := map[string]string{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		for k := range hdr.PAXRecords {
			if isXattrPAX(k) {
				t.Fatalf("xattr record %q survived: %v", k, hdr.PAXRecords)
			}
		}
		if hdr.Typeflag == tar.TypeReg {
			data, _ := io.ReadAll(tr)
			got[hdr.Name] = string(data)
		}
	}
	return got
}

func TestSanitizeTarUnwrapsCodeSandboxBundle(t *testing.T) {
	dir := t.TempDir()
	bundle := filepath.Join(dir, "code-sandbox-rootfs-linux-amd64.tar.gz")
	writeBundleTarGz(t, bundle)
	dst := filepath.Join(dir, "rootfs.tar")
	if err := sanitizeTar(context.Background(), bundle, dst, nil); err != nil {
		t.Fatalf("sanitizeTar bundle: %v", err)
	}
	got := readTarFiles(t, dst)
	if got["etc/manifest.json"] != "hello rootfs" {
		t.Fatalf("inner rootfs not extracted: %v", got)
	}
	if _, has := got["manifest.json"]; has {
		t.Fatalf("bundle manifest leaked into rootfs: %v", got)
	}
}

func TestSanitizeTarDropsXattrAndKeepsContent(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "rootfs.tar.gz")
	writeXattrTarGz(t, src)
	dst := filepath.Join(dir, "out.tar")
	if err := sanitizeTar(context.Background(), src, dst, nil); err != nil {
		t.Fatalf("sanitizeTar: %v", err)
	}
	if err := checkTar(dst); err != nil {
		t.Fatalf("checkTar after sanitize: %v", err)
	}
	f, err := os.Open(dst)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	tr := tar.NewReader(f)
	got := map[string]string{}
	symlink := ""
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		for k := range hdr.PAXRecords {
			if isXattrPAX(k) {
				t.Fatalf("xattr record %q survived: %v", k, hdr.PAXRecords)
			}
		}
		if hdr.Typeflag == tar.TypeSymlink {
			symlink = hdr.Name + "->" + hdr.Linkname
			continue
		}
		if hdr.Typeflag == tar.TypeReg {
			data, _ := io.ReadAll(tr)
			got[hdr.Name] = string(data)
		}
	}
	if got["etc/manifest.json"] != "hello rootfs" {
		t.Fatalf("manifest content = %q", got["etc/manifest.json"])
	}
	if symlink != "etc/link.json->manifest.json" {
		t.Fatalf("symlink = %q", symlink)
	}
	foundLong := false
	for name, v := range got {
		if len(name) > 120 && v == "abc" {
			foundLong = true
		}
	}
	if !foundLong {
		t.Fatalf("long-name file lost: %v", got)
	}
}

func TestPrepareImportTarCachesNormalized(t *testing.T) {
	p := Paths{Local: t.TempDir()}
	if err := os.MkdirAll(p.RootfsDir(), 0o755); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(p.RootfsDir(), "rootfs-sample.tar.gz")
	writeXattrTarGz(t, src)
	first, err := PrepareImportTar(context.Background(), p, src, nil)
	if err != nil {
		t.Fatalf("first: %v", err)
	}
	info1, _ := os.Stat(first)
	second, err := PrepareImportTar(context.Background(), p, src, nil)
	if err != nil {
		t.Fatalf("second: %v", err)
	}
	if second != first || !strings.HasSuffix(first, ".wsl.tar") {
		t.Fatalf("second = %q, first = %q", second, first)
	}
	info2, _ := os.Stat(second)
	if !info1.ModTime().Equal(info2.ModTime()) {
		t.Fatal("expected cached normalized tar to be reused without rewriting")
	}
}

func utf16leBytes(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, 2+2*len(u))
	b[0], b[1] = 0xff, 0xfe
	for i, v := range u {
		binary.LittleEndian.PutUint16(b[2+2*i:], v)
	}
	return b
}

func TestDecodeConsoleOutput(t *testing.T) {
	if got := decodeConsoleOutput([]byte("WSL 版本： 2.4.13.0\n")); got != "WSL 版本： 2.4.13.0\n" {
		t.Fatalf("utf8 decode = %q", got)
	}
	u := utf16leBytes("WSL 版本： 2.4.13.0")
	if got := decodeConsoleOutput(u); got != "WSL 版本： 2.4.13.0" {
		t.Fatalf("utf16 decode = %q", got)
	}
	// 没有 BOM 的 UTF-16LE（wsl.exe 管道输出常见）。
	raw := utf16leBytes("WSL version 2.4.13.0")[2:]
	if got := decodeConsoleOutput(raw); got != "WSL version 2.4.13.0" {
		t.Fatalf("utf16 without bom decode = %q", got)
	}
}

func TestParseContentRangeTotal(t *testing.T) {
	cases := map[string]int64{
		"bytes 100-199/200": 200,
		"bytes */265030646": 265030646,
		"":                  -1,
		"garbage":           -1,
	}
	for in, want := range cases {
		if got := parseContentRangeTotal(in); got != want {
			t.Errorf("parseContentRangeTotal(%q) = %d, want %d", in, got, want)
		}
	}
}

// fakeWSLObserver 是确定性的 WSL 观察器：不调用 wsl.exe / 注册表，每个用例
// 独立持有，没有包级可变状态，可被并发测试安全使用。
type fakeWSLObserver struct {
	info          WSLInfo
	statusOK      bool
	rebootPending bool
}

func (f *fakeWSLObserver) Detect() WSLInfo     { return f.info }
func (f *fakeWSLObserver) StatusOK() bool      { return f.statusOK }
func (f *fakeWSLObserver) RebootPending() bool { return f.rebootPending }

func readyWSLObserver(version string) *fakeWSLObserver {
	return &fakeWSLObserver{
		info:     WSLInfo{Installed: true, Version: version, Message: "WSL version " + version},
		statusOK: true,
	}
}

// TestCheckEnvClearsRestartWhenWSLReady 用注入 Observer 稳定覆盖 CheckEnv
// 的全部重启标记分支，不依赖本机是否安装 WSL、是否待重启：
//
//	① Installed+Ready+无重启 → 清除 RestartRequired/安装标记，usable=true；
//	② Installed 但 wsl --status 失败或系统待重启 → RestartRequired 保持、
//	   RestartPending=true；
//	③ 确定未安装且上次安装中断 → 回到 fresh/failed 分支（清重启标记、记中断原因）；
//	④ 安装中且当前可用 → 收尾为干净的版本状态；
//	⑤ 探测 Unknown/错误 → 保守不假装 Usable，且不清除/覆盖重启与安装标记。
func TestCheckEnvClearsRestartWhenWSLReady(t *testing.T) {
	const version = "2.4.13.0"
	cases := []struct {
		name string
		seed SetupState
		obs  WSLObserver

		wantUsable         bool
		wantRestartPending bool
		wantUnknown        bool

		wantRestartRequired bool
		wantInstallStarted  bool
		wantPhase           string
		wantVersion         string
		wantErrContains     string
		wantStateUntouched  bool
	}{
		{
			name: "1-ready-clears-restart-and-install-markers",
			seed: SetupState{WSLInstallStarted: true, RestartRequired: true, WSLPhase: "restart_pending"},
			obs:  readyWSLObserver(version),

			wantUsable:         true,
			wantRestartPending: false,

			wantRestartRequired: false,
			wantInstallStarted:  false,
			wantPhase:           "",
			wantVersion:         version,
		},
		{
			name: "1b-ready-pure-restart-marker-cleared",
			seed: SetupState{RestartRequired: true, WSLPhase: "restart_pending"},
			obs:  readyWSLObserver(version),

			wantUsable:         true,
			wantRestartPending: false,

			wantRestartRequired: false,
			wantInstallStarted:  false,
			wantPhase:           "",
			wantVersion:         version,
		},
		{
			name: "2a-installed-but-status-fails-keeps-restart-pending",
			seed: SetupState{WSLInstallStarted: true, RestartRequired: true, WSLPhase: "installing"},
			obs:  &fakeWSLObserver{info: WSLInfo{Installed: true, Version: version}, statusOK: false},

			wantUsable:         false,
			wantRestartPending: true,

			wantRestartRequired: true,
			wantInstallStarted:  false,
			wantPhase:           "restart_pending",
		},
		{
			name: "2b-installed-but-reboot-pending-keeps-restart-pending",
			seed: SetupState{WSLInstallStarted: true, RestartRequired: true, WSLPhase: "installing"},
			obs:  &fakeWSLObserver{info: WSLInfo{Installed: true, Version: version}, statusOK: true, rebootPending: true},

			wantUsable:         false,
			wantRestartPending: true,

			wantRestartRequired: true,
			wantInstallStarted:  false,
			wantPhase:           "restart_pending",
		},
		{
			name: "2c-pure-restart-marker-while-not-ready-stays",
			seed: SetupState{RestartRequired: true, WSLPhase: "restart_pending"},
			obs:  &fakeWSLObserver{info: WSLInfo{Installed: true, Version: version}, statusOK: false},

			wantUsable:         false,
			wantRestartPending: true,

			wantRestartRequired: true,
			wantInstallStarted:  false,
			wantPhase:           "restart_pending",
		},
		{
			name: "3-not-installed-and-interrupted-goes-fresh-failed",
			seed: SetupState{WSLInstallStarted: true, RestartRequired: true, WSLPhase: "installing"},
			obs:  &fakeWSLObserver{info: WSLInfo{Installed: false, Message: "未安装"}, statusOK: false},

			wantUsable:         false,
			wantRestartPending: false,

			wantRestartRequired: false,
			wantInstallStarted:  false,
			wantPhase:           "failed",
			wantErrContains:     "中断",
		},
		{
			name: "4-installing-and-now-usable-finalizes",
			seed: SetupState{WSLInstallStarted: true, WSLPhase: "installing"},
			obs:  readyWSLObserver(version),

			wantUsable:         true,
			wantRestartPending: false,

			wantRestartRequired: false,
			wantInstallStarted:  false,
			wantPhase:           "",
			wantVersion:         version,
		},
		{
			name: "5a-unknown-with-restart-marker-conserves-state",
			seed: SetupState{RestartRequired: true, WSLPhase: "restart_pending"},
			obs:  &fakeWSLObserver{info: WSLInfo{Installed: false, Unknown: true, Message: "probe timeout"}, statusOK: false},

			wantUsable:         false,
			wantRestartPending: true,
			wantUnknown:        true,

			wantRestartRequired: true,
			wantInstallStarted:  false,
			wantPhase:           "restart_pending",
			wantStateUntouched:  true,
		},
		{
			name: "5b-unknown-while-installing-does-not-mark-failed",
			seed: SetupState{WSLInstallStarted: true, WSLPhase: "installing"},
			obs:  &fakeWSLObserver{info: WSLInfo{Installed: false, Unknown: true}, statusOK: false},

			wantUsable:         false,
			wantRestartPending: false,
			wantUnknown:        true,

			wantRestartRequired: false,
			wantInstallStarted:  true,
			wantPhase:           "installing",
			wantStateUntouched:  true,
		},
		{
			name: "5c-unknown-even-if-version-reported-installed",
			seed: SetupState{RestartRequired: true, WSLPhase: "restart_pending"},
			obs:  &fakeWSLObserver{info: WSLInfo{Installed: true, Unknown: true, Version: version}, statusOK: true},

			wantUsable:         false,
			wantRestartPending: true,
			wantUnknown:        true,

			wantRestartRequired: true,
			wantPhase:           "restart_pending",
			wantStateUntouched:  true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := Paths{Local: t.TempDir()}
			saveSetupState(p, tc.seed)
			before, _ := os.ReadFile(setupStatePath(p))

			env := CheckEnv(p, WithWSLObserver(tc.obs))

			if env.WSL.Usable != tc.wantUsable {
				t.Errorf("WSL.Usable = %v, want %v (wsl=%+v restartPending=%v)",
					env.WSL.Usable, tc.wantUsable, env.WSL, env.RestartPending)
			}
			if env.RestartPending != tc.wantRestartPending {
				t.Errorf("RestartPending = %v, want %v", env.RestartPending, tc.wantRestartPending)
			}
			if env.WSL.Unknown != tc.wantUnknown {
				t.Errorf("WSL.Unknown = %v, want %v", env.WSL.Unknown, tc.wantUnknown)
			}

			st := loadSetupState(p)
			if st.RestartRequired != tc.wantRestartRequired {
				t.Errorf("persisted RestartRequired = %v, want %v (state=%+v)", st.RestartRequired, tc.wantRestartRequired, st)
			}
			if st.WSLInstallStarted != tc.wantInstallStarted {
				t.Errorf("persisted WSLInstallStarted = %v, want %v", st.WSLInstallStarted, tc.wantInstallStarted)
			}
			if st.WSLPhase != tc.wantPhase {
				t.Errorf("persisted WSLPhase = %q, want %q", st.WSLPhase, tc.wantPhase)
			}
			if tc.wantVersion != "" && st.WSLVersion != tc.wantVersion {
				t.Errorf("persisted WSLVersion = %q, want %q", st.WSLVersion, tc.wantVersion)
			}
			if tc.wantErrContains != "" && !strings.Contains(st.WSLLastError, tc.wantErrContains) {
				t.Errorf("WSLLastError = %q, want substring %q", st.WSLLastError, tc.wantErrContains)
			}
			if tc.wantStateUntouched {
				after, _ := os.ReadFile(setupStatePath(p))
				if !bytes.Equal(before, after) {
					t.Errorf("Unknown probe must not rewrite setup state:\nbefore=%s\nafter=%s", before, after)
				}
			}
		})
	}
}

// TestCheckEnvObserverConcurrent 验证按调用注入独立 observer/目录时，
// 并发 CheckEnv 之间没有共享可变状态或数据竞争。
func TestCheckEnvObserverConcurrent(t *testing.T) {
	base := t.TempDir()
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			p := Paths{Local: filepath.Join(base, fmt.Sprintf("g%d", i))}
			obs := &fakeWSLObserver{
				info:     WSLInfo{Installed: true, Version: fmt.Sprintf("2.%d.0", i)},
				statusOK: true,
			}
			saveSetupState(p, SetupState{RestartRequired: true, WSLPhase: "restart_pending"})
			env := CheckEnv(p, WithWSLObserver(obs))
			if !env.WSL.Usable || env.RestartPending {
				t.Errorf("goroutine %d: usable=%v restartPending=%v", i, env.WSL.Usable, env.RestartPending)
			}
			st := loadSetupState(p)
			if st.RestartRequired || st.WSLPhase != "" {
				t.Errorf("goroutine %d: markers not cleared: %+v", i, st)
			}
		}(i)
	}
	wg.Wait()
}

// TestVerifyWSLAfterRestartWithObserver 覆盖「重新检测」入口在注入观察器下
// 的成功、确定未安装、Unknown 保守三条路径。
func TestVerifyWSLAfterRestartWithObserver(t *testing.T) {
	t.Run("ready-clears", func(t *testing.T) {
		p := Paths{Local: t.TempDir()}
		saveSetupState(p, SetupState{RestartRequired: true, WSLPhase: "restart_pending"})
		env, err := VerifyWSLAfterRestart(p, WithWSLObserver(readyWSLObserver("2.4.13.0")))
		if err != nil {
			t.Fatalf("VerifyWSLAfterRestart: %v", err)
		}
		if !env.WSL.Usable || env.RestartPending {
			t.Fatalf("unexpected env: %+v", env)
		}
		st := loadSetupState(p)
		if st.RestartRequired || st.WSLInstallStarted || st.WSLPhase != "" {
			t.Fatalf("markers not cleared: %+v", st)
		}
	})

	t.Run("not-installed-keeps-marker", func(t *testing.T) {
		p := Paths{Local: t.TempDir()}
		saveSetupState(p, SetupState{RestartRequired: true, WSLPhase: "restart_pending"})
		env, err := VerifyWSLAfterRestart(p, WithWSLObserver(&fakeWSLObserver{
			info: WSLInfo{Installed: false, Message: "未安装"},
		}))
		if err == nil || !strings.Contains(err.Error(), "仍未安装") {
			t.Fatalf("err=%v, want 仍未安装", err)
		}
		if env.WSL.Usable {
			t.Fatal("must not be usable when not installed")
		}
		st := loadSetupState(p)
		if !st.RestartRequired || st.WSLPhase != "restart_pending" {
			t.Fatalf("early-return path must not clear marker: %+v", st)
		}
	})

	t.Run("unknown-conserves-marker", func(t *testing.T) {
		p := Paths{Local: t.TempDir()}
		saveSetupState(p, SetupState{RestartRequired: true, WSLPhase: "restart_pending"})
		env, err := VerifyWSLAfterRestart(p, WithWSLObserver(&fakeWSLObserver{
			info: WSLInfo{Installed: false, Unknown: true},
		}))
		if err == nil || !strings.Contains(err.Error(), "无法确认") {
			t.Fatalf("err=%v, want 无法确认", err)
		}
		if env.WSL.Usable || !env.RestartPending {
			t.Fatalf("unknown must stay conservative: %+v", env)
		}
		st := loadSetupState(p)
		if !st.RestartRequired || st.WSLPhase != "restart_pending" {
			t.Fatalf("unknown path must not clear marker: %+v", st)
		}
	})
}

// TestCheckEnvDefaultObserverSmoke 验证生产默认观察器接线不会 panic，
// 且在 WSL 未确认可用时绝不报告 Ready。不依赖具体机器状态，也不修改真实
// 数据目录（使用 t.TempDir）。
func TestCheckEnvDefaultObserverSmoke(t *testing.T) {
	p := Paths{Local: t.TempDir()}
	env := CheckEnv(p)
	if env.WSL.Usable && !env.WSL.Installed {
		t.Fatal("Usable=true but Installed=false is impossible")
	}
	if !env.WSL.Usable && env.Ready {
		t.Fatalf("Ready must be false when WSL is not usable: %+v", env)
	}
}

// 已经干净且完整的普通 tar 应该直接给 wsl --import 用，不再拷贝一份
// normalized 镜像（省 750 MB 和约 30 秒）。
func TestPrepareImportTarFastPathCleanTar(t *testing.T) {
	p := Paths{Local: t.TempDir()}
	if err := os.MkdirAll(p.RootfsDir(), 0o755); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(p.RootfsDir(), "clean.tar")
	f, err := os.Create(src)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(f)
	for name, data := range map[string]string{
		"bin/sh":     "#!/bin/sh\n",
		"etc/passwd": "root:x:0:0::/root:/bin/sh\n",
	} {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	got, err := PrepareImportTar(context.Background(), p, src, nil)
	if err != nil {
		t.Fatalf("PrepareImportTar: %v", err)
	}
	if got != src {
		t.Fatalf("clean tar should be used in place, got %q", got)
	}
}

func TestInspectRootfsTarReportsXattr(t *testing.T) {
	dir := t.TempDir()
	gz := filepath.Join(dir, "rootfs.tar.gz")
	writeXattrTarGz(t, gz)
	complete, hasXattr := inspectRootfsTar(gz)
	if !complete || !hasXattr {
		t.Fatalf("inspect = complete:%v hasXattr:%v", complete, hasXattr)
	}
	out := filepath.Join(dir, "out.tar")
	if err := sanitizeTar(context.Background(), gz, out, nil); err != nil {
		t.Fatal(err)
	}
	complete, hasXattr = inspectRootfsTar(out)
	if !complete || hasXattr {
		t.Fatalf("after sanitize = complete:%v hasXattr:%v", complete, hasXattr)
	}
}
