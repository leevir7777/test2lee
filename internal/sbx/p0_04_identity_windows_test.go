//go:build windows

package sbx

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// p0_04 代理身份持久化/严格终止与浏览器 Pending 状态的真实进程故障注入。
// 所有查询接缝（proxyProbeProcess / proxyProbeCommandLine / proxyKillProcess /
// browserProfileStateAt / killBrowserProcess）均在 t.Cleanup 中还原。

func startP004SleepProc(t *testing.T, exe, cfgPath string) (*exec.Cmd, int) {
	t.Helper()
	cmd := exec.Command(exe, "run", "-c", cfgPath)
	cmd.SysProcAttr = hideWindow()
	if err := cmd.Start(); err != nil {
		t.Fatalf("start fake proxy %s: %v", exe, err)
	}
	pid := cmd.Process.Pid
	t.Cleanup(func() {
		_ = killPID(pid)
		_ = cmd.Wait()
	})
	return cmd, pid
}

func writeP004Record(t *testing.T, dir, name string, rec *ProxyPIDRecord) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	if err := writeProxyPIDRecordAtomic(path, rec); err != nil {
		t.Fatalf("write record: %v", err)
	}
	return path
}

func p004WaitDead(t *testing.T, pid int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if !processAlive(pid) {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("pid %d did not exit", pid)
}

func p004FileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// 两个沙箱使用同一个假代理 exe、不同配置与 PID：停一个不能影响另一个。
func TestP004TwoSandboxesSameExeIndependentStop(t *testing.T) {
	exe := buildFaultInjectExe(t, "sing-box.exe", false)
	dir1 := t.TempDir()
	dir2 := t.TempDir()
	cfg1 := filepath.Join(dir1, "host-singbox.json")
	cfg2 := filepath.Join(dir2, "host-singbox.json")
	if err := os.WriteFile(cfg1, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg2, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}

	_, pid1 := startP004SleepProc(t, exe, cfg1)
	_, pid2 := startP004SleepProc(t, exe, cfg2)
	created1 := processCreationMS(pid1)
	created2 := processCreationMS(pid2)

	// 命令行查询接缝：返回各自真实形态的 -c 配置参数，避免依赖 WMI。
	cmdLines := map[int]string{
		pid1: `"` + exe + `" run -c "` + cfg1 + `"`,
		pid2: `"` + exe + `" run -c "` + cfg2 + `"`,
	}
	oldCmd := proxyProbeCommandLine
	proxyProbeCommandLine = func(pid int) (string, bool, error) {
		return cmdLines[pid], true, nil
	}
	t.Cleanup(func() { proxyProbeCommandLine = oldCmd })

	path1 := writeP004Record(t, dir1, "host-singbox.pid", &ProxyPIDRecord{
		SandboxID: "sbxA", Generation: "sbxA@2026-01-01T00:00:00Z",
		PID: pid1, ProcessCreatedAtMS: created1, ExePath: exe,
		ConfigPath: cfg1, Role: proxyRoleSingbox, StartedAt: now(),
	})
	path2 := writeP004Record(t, dir2, "host-singbox.pid", &ProxyPIDRecord{
		SandboxID: "sbxB", Generation: "sbxB@2026-01-01T00:00:00Z",
		PID: pid2, ProcessCreatedAtMS: created2, ExePath: exe,
		ConfigPath: cfg2, Role: proxyRoleSingbox, StartedAt: now(),
	})

	if err := stopProxyPID(path1); err != nil {
		t.Fatalf("stop sandbox A should succeed: %v", err)
	}
	if processAlive(pid1) {
		t.Fatal("pid1 should have been killed")
	}
	if p004FileExists(path1) {
		t.Fatal("own exited record should be removed")
	}
	if !processAlive(pid2) {
		t.Fatal("stopping A must not kill sandbox B's process")
	}
	if !p004FileExists(path2) {
		t.Fatal("sandbox B PID record must remain")
	}
}

// PID 被复用（创建时间不符）或 exe/配置不符 -> Other：只清记录，绝不杀当前进程。
func TestP004OtherReusedPIDClearsRecordWithoutKill(t *testing.T) {
	exe := buildFaultInjectExe(t, "sing-box.exe", false)
	dir := t.TempDir()
	cfg := filepath.Join(dir, "host-singbox.json")
	_, pid := startP004SleepProc(t, exe, cfg)
	realCreated := processCreationMS(pid)

	killed := 0
	oldKill := proxyKillProcess
	proxyKillProcess = func(p int) error {
		killed++
		return oldKill(p)
	}
	t.Cleanup(func() { proxyKillProcess = oldKill })

	// 1) 创建时间严重不符（PID 复用）。
	path := writeP004Record(t, dir, "host-singbox.pid", &ProxyPIDRecord{
		PID: pid, ProcessCreatedAtMS: realCreated + 1_000_000, ExePath: exe,
		ConfigPath: cfg, Role: proxyRoleSingbox,
	})
	if err := stopProxyPID(path); err != nil {
		t.Fatalf("Other stale record should clear without error: %v", err)
	}
	if killed != 0 {
		t.Fatalf("Other process must not be killed, kill calls=%d", killed)
	}
	if !processAlive(pid) {
		t.Fatal("current reused PID process must stay alive")
	}
	if p004FileExists(path) {
		t.Fatal("Other record should be removed")
	}

	// 2) 完整 exe 路径不符（同名/不同镜像）。
	path2 := writeP004Record(t, dir, "host-clash.pid", &ProxyPIDRecord{
		PID: pid, ProcessCreatedAtMS: realCreated, ExePath: `C:\Windows\notepad.exe`,
		Role: proxyRoleClash,
	})
	if err := stopProxyPID(path2); err != nil {
		t.Fatalf("exe-mismatch Other should clear: %v", err)
	}
	if killed != 0 {
		t.Fatalf("exe-mismatch must not kill, kill calls=%d", killed)
	}
	if !processAlive(pid) {
		t.Fatal("foreign-image process must stay alive")
	}
}

// 查询失败/信息缺失 -> Unknown：拒绝终止、不删记录、不覆盖，错误可被 errors.Is 识别。
func TestP004UnknownRefusesKillAndKeepsRecord(t *testing.T) {
	exe := buildFaultInjectExe(t, "sing-box.exe", false)
	dir := t.TempDir()
	cfg := filepath.Join(dir, "host-singbox.json")
	_, pid := startP004SleepProc(t, exe, cfg)
	created := processCreationMS(pid)

	oldProbe := proxyProbeProcess
	oldKill := proxyKillProcess
	killed := 0
	proxyProbeProcess = func(p int) proxyProcessProbe {
		return proxyProcessProbe{Exists: true, Alive: true, OpenErr: errors.New("Access is denied")}
	}
	proxyKillProcess = func(p int) error { killed++; return oldKill(p) }
	t.Cleanup(func() {
		proxyProbeProcess = oldProbe
		proxyKillProcess = oldKill
	})

	path := writeP004Record(t, dir, "host-singbox.pid", &ProxyPIDRecord{
		SandboxID: "sbX", PID: pid, ProcessCreatedAtMS: created, ExePath: exe,
		ConfigPath: cfg, Role: proxyRoleSingbox,
	})
	before, _ := os.ReadFile(path)

	err := stopProxyPID(path)
	if err == nil {
		t.Fatal("unknown identity must refuse termination")
	}
	if !errors.Is(err, ErrProxyIdentityUnknown) {
		t.Fatalf("error should wrap ErrProxyIdentityUnknown: %v", err)
	}
	if !strings.Contains(err.Error(), "拒绝终止") || !strings.Contains(err.Error(), "人工") {
		t.Fatalf("error should give manual-handling hint: %v", err)
	}
	if killed != 0 {
		t.Fatal("Unknown must not kill")
	}
	if !processAlive(pid) {
		t.Fatal("process must remain alive")
	}
	after, _ := os.ReadFile(path)
	if string(after) != string(before) {
		t.Fatal("Unknown PID file must not be modified or deleted")
	}

	// 命令行查询为空（结构化记录带 config）同样 Unknown。
	proxyProbeProcess = oldProbe
	oldCmd := proxyProbeCommandLine
	proxyProbeCommandLine = func(p int) (string, bool, error) { return "", true, nil }
	path2 := writeP004Record(t, dir, "host-singbox-cmd.pid", &ProxyPIDRecord{
		PID: pid, ProcessCreatedAtMS: created, ExePath: exe,
		ConfigPath: cfg, Role: proxyRoleSingbox,
	})
	if err := stopProxyPID(path2); err == nil || !errors.Is(err, ErrProxyIdentityUnknown) {
		t.Fatalf("empty command line must be Unknown, got %v", err)
	}
	if !p004FileExists(path2) {
		t.Fatal("command-line Unknown record must be retained")
	}
	proxyProbeCommandLine = oldCmd
}

// 确认进程已退出 -> 清记录。
func TestP004ExitedClearsRecord(t *testing.T) {
	exe := buildFaultInjectExe(t, "sing-box.exe", true)
	dir := t.TempDir()
	cfg := filepath.Join(dir, "host-singbox.json")
	_, pid := startP004SleepProc(t, exe, cfg)
	created := processCreationMS(pid)
	p004WaitDead(t, pid)

	path := writeP004Record(t, dir, "host-singbox.pid", &ProxyPIDRecord{
		PID: pid, ProcessCreatedAtMS: created, ExePath: exe,
		ConfigPath: cfg, Role: proxyRoleSingbox,
	})
	if err := stopProxyPID(path); err != nil {
		t.Fatalf("exited record cleanup: %v", err)
	}
	if p004FileExists(path) {
		t.Fatal("exited PID file should be removed")
	}
}

// 旧版纯数字 PID 兼容：同名镜像正常停止；未知 exe 不误杀；查询失败保留。
func TestP004LegacyNumericPIDCompatibility(t *testing.T) {
	// 同名 sing-box 镜像：数字文件可正常停止。
	exe := buildFaultInjectExe(t, "sing-box.exe", false)
	dir := t.TempDir()
	_, pid := startP004SleepProc(t, exe, filepath.Join(dir, "c.json"))
	numPath := filepath.Join(dir, "host-singbox.pid")
	if err := os.WriteFile(numPath, []byte(strconv.Itoa(pid)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := stopProxyPID(numPath); err != nil {
		t.Fatalf("legacy matching numeric pid should stop: %v", err)
	}
	if processAlive(pid) {
		t.Fatal("legacy own process should be killed")
	}

	// 外镜像（PID 复用）：Other，只清记录不杀。
	foreign := buildFaultInjectExe(t, "notepad-fake.exe", false)
	dir2 := t.TempDir()
	_, pid2 := startP004SleepProc(t, foreign, filepath.Join(dir2, "c.json"))
	numPath2 := filepath.Join(dir2, "host-singbox.pid")
	if err := os.WriteFile(numPath2, []byte(strconv.Itoa(pid2)), 0o600); err != nil {
		t.Fatal(err)
	}
	killed := 0
	oldKill := proxyKillProcess
	proxyKillProcess = func(p int) error { killed++; return oldKill(p) }
	if err := stopProxyPID(numPath2); err != nil {
		t.Fatalf("legacy foreign image should clear as Other: %v", err)
	}
	proxyKillProcess = oldKill
	if killed != 0 || !processAlive(pid2) {
		t.Fatalf("legacy foreign process must not be killed (killed=%d alive=%v)", killed, processAlive(pid2))
	}

	// 查询失败：Unknown，拒绝终止并保留数字文件。
	dir3 := t.TempDir()
	_, pid3 := startP004SleepProc(t, exe, filepath.Join(dir3, "c.json"))
	numPath3 := filepath.Join(dir3, "host-singbox.pid")
	if err := os.WriteFile(numPath3, []byte(strconv.Itoa(pid3)), 0o600); err != nil {
		t.Fatal(err)
	}
	oldProbe := proxyProbeProcess
	proxyProbeProcess = func(p int) proxyProcessProbe {
		return proxyProcessProbe{Exists: true, Alive: true, ExeOK: false}
	}
	err := stopProxyPID(numPath3)
	proxyProbeProcess = oldProbe
	if err == nil || !errors.Is(err, ErrProxyIdentityUnknown) {
		t.Fatalf("legacy query failure must be Unknown: %v", err)
	}
	if !p004FileExists(numPath3) {
		t.Fatal("legacy Unknown pid file must be retained")
	}
	if !processAlive(pid3) {
		t.Fatal("unknown legacy process must not be killed")
	}
}

// 启动前占用检查：Own 拒绝重复启动、Unknown 拒绝覆盖、Exited 可清理。
func TestP004PreflightPIDWritable(t *testing.T) {
	exe := buildFaultInjectExe(t, "mihomo.exe", false)
	dir := t.TempDir()
	cfg := filepath.Join(dir, "host-clash.yaml")
	_, pid := startP004SleepProc(t, exe, cfg)
	created := processCreationMS(pid)
	path := writeP004Record(t, dir, "host-clash.pid", &ProxyPIDRecord{
		PID: pid, ProcessCreatedAtMS: created, ExePath: exe, ConfigPath: cfg, Role: proxyRoleClash,
	})
	if err := ensureProxyPIDWritable(path); err == nil {
		t.Fatal("own running proxy must block overwrite/start")
	}

	oldProbe := proxyProbeProcess
	proxyProbeProcess = func(p int) proxyProcessProbe {
		return proxyProcessProbe{Exists: true, Alive: true, OpenErr: errors.New("denied")}
	}
	if err := ensureProxyPIDWritable(path); err == nil {
		t.Fatal("unknown pid record must block overwrite")
	}
	proxyProbeProcess = oldProbe

	// 外部结束该代理，制造“确认退出”的 PID 记录，再验证 preflight 清记录。
	_ = killPID(pid)
	p004WaitDead(t, pid)
	if err := ensureProxyPIDWritable(path); err != nil {
		t.Fatalf("exited record should be cleaned: %v", err)
	}
	if p004FileExists(path) {
		t.Fatal("exited record should be removed by preflight")
	}
}

// StopProxyAt 聚合多个文件：Unknown 保留并返回错误，Exited 清理。
func TestP004StopProxyAtAggregatesUnknownAndExited(t *testing.T) {
	exe := buildFaultInjectExe(t, "sing-box.exe", true)
	dir := t.TempDir()
	cfg := filepath.Join(dir, "host-singbox.json")
	_, deadPID := startP004SleepProc(t, exe, cfg)
	p004WaitDead(t, deadPID)

	unknownPath := filepath.Join(dir, "host-singbox.pid")
	if err := os.WriteFile(unknownPath, []byte("123456"), 0o600); err != nil {
		t.Fatal(err)
	}
	exitedPath := filepath.Join(dir, "host-clash.pid")
	if err := os.WriteFile(exitedPath, []byte(strconv.Itoa(deadPID)), 0o600); err != nil {
		t.Fatal(err)
	}

	oldProbe := proxyProbeProcess
	proxyProbeProcess = func(p int) proxyProcessProbe {
		if p == 123456 {
			return proxyProcessProbe{Exists: true, Alive: true, OpenErr: errors.New("denied")}
		}
		return oldProbe(p)
	}
	err := StopProxyAt(dir)
	proxyProbeProcess = oldProbe

	if err == nil || !errors.Is(err, ErrProxyIdentityUnknown) {
		t.Fatalf("StopProxyAt should aggregate unknown error, got %v", err)
	}
	if !p004FileExists(unknownPath) {
		t.Fatal("unknown singbox record retained")
	}
	if p004FileExists(exitedPath) {
		t.Fatal("exited clash record should be removed")
	}
}

// PID 记录三种格式解析（JSON / 旧数字 / key=value）。
func TestP004PIDRecordParseFormats(t *testing.T) {
	dir := t.TempDir()
	jsonPath := filepath.Join(dir, "host-xray-2.pid")
	rec := &ProxyPIDRecord{
		Version: 2, SandboxID: "sb1", Generation: "sb1@t", PID: 4321,
		ProcessCreatedAtMS: 123456789, ExePath: `C:\xray\xray.exe`,
		ConfigPath: `C:\cfg\host-xray-2.json`, Role: proxyRoleXray, StartedAt: "2026-01-01T00:00:00Z",
	}
	if err := writeProxyPIDRecordAtomic(jsonPath, rec); err != nil {
		t.Fatal(err)
	}
	got, err := readProxyPIDRecord(jsonPath)
	if err != nil || got.PID != 4321 || got.SandboxID != "sb1" || got.ConfigPath == "" || got.Role != proxyRoleXray {
		t.Fatalf("json record round-trip: %+v err=%v", got, err)
	}

	numPath := filepath.Join(dir, "host-singbox.pid")
	if err := os.WriteFile(numPath, []byte("  8888 \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gotNum, err := readProxyPIDRecord(numPath)
	if err != nil || gotNum.PID != 8888 || gotNum.Role != proxyRoleSingbox || gotNum.Version != 1 {
		t.Fatalf("legacy numeric parse: %+v err=%v", gotNum, err)
	}

	kvPath := filepath.Join(dir, "host-clash.pid")
	kv := "pid=9999\nrole=clash\nprocess_created_at_ms=555\nexe_path=C:\\mihomo\\mihomo.exe\nconfig_path=C:\\cfg\\host-clash.yaml\nsandbox_id=sb9\ngeneration=sb9@t\n"
	if err := os.WriteFile(kvPath, []byte(kv), 0o600); err != nil {
		t.Fatal(err)
	}
	gotKV, err := readProxyPIDRecord(kvPath)
	if err != nil || gotKV.PID != 9999 || gotKV.ProcessCreatedAtMS != 555 ||
		gotKV.Role != proxyRoleClash || gotKV.SandboxID != "sb9" || gotKV.ConfigPath == "" {
		t.Fatalf("key=value parse: %+v err=%v", gotKV, err)
	}

	badPath := filepath.Join(dir, "host-xray-3.pid")
	if err := os.WriteFile(badPath, []byte("not-a-pid-record"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readProxyPIDRecord(badPath); err == nil {
		t.Fatal("corrupt pid file should error (Unknown)")
	}
}

// 浏览器关闭等待期间查询失败：返回 pending/unknown，保留 PID，状态反映 Pending，
// 且清理被拒绝。
func TestP004BrowserCloseWaitQueryFailurePending(t *testing.T) {
	svc := newFeatureService(t)
	svc.Paths.Roaming = t.TempDir()
	sb := newFeatureSandbox(t, svc, "")
	profile := browserProfileDir(svc.Paths, sb.ID)
	if err := os.MkdirAll(profile, 0o755); err != nil {
		t.Fatal(err)
	}
	exe := buildFaultInjectExe(t, "chrome.exe", false)
	pid, _ := startFaultInjectBrowser(t, svc, sb.ID, profile, exe)

	killed := false
	oldState := browserProfileStateAt
	oldKill := killBrowserProcess
	oldWait := browserCloseWait
	browserProfileStateAt = func(p int, prof string, created int64) int {
		if killed {
			return -1 // 终止后身份查询失败
		}
		return 1
	}
	killBrowserProcess = func(p int) error {
		killed = true
		return oldKill(p)
	}
	browserCloseWait = 300 * time.Millisecond
	t.Cleanup(func() {
		browserProfileStateAt = oldState
		killBrowserProcess = oldKill
		browserCloseWait = oldWait
	})

	err := svc.CloseBrowser(context.Background(), sb.ID)
	if err == nil {
		t.Fatal("close must return an unconfirmed/pending error when queries fail")
	}
	if !strings.Contains(err.Error(), "无法确认") && !strings.Contains(err.Error(), "未确认") {
		t.Fatalf("pending close error should be explicit: %v", err)
	}
	pidFile := filepath.Join(svc.Paths.BrowserDir(sb.ID), browserPIDFile)
	if !p004FileExists(pidFile) {
		t.Fatal("PID record must be retained when close exit is unconfirmed")
	}

	st, serr := svc.BrowserStatusFor(sb.ID)
	if serr != nil {
		t.Fatal(serr)
	}
	if !st.Pending || !st.Unknown {
		t.Fatalf("status should be Pending+Unknown after failed close: %+v", st)
	}
	if _, err := svc.ClearBrowserData(sb.ID, "cache", false); err == nil {
		t.Fatal("clear must be rejected while Pending")
	}
	_ = pid
}

// 确认浏览器进程退出后关闭成功并清理 PID 记录。
func TestP004BrowserConfirmedExitClearsRecord(t *testing.T) {
	svc := newFeatureService(t)
	svc.Paths.Roaming = t.TempDir()
	sb := newFeatureSandbox(t, svc, "")
	profile := browserProfileDir(svc.Paths, sb.ID)
	if err := os.MkdirAll(profile, 0o755); err != nil {
		t.Fatal(err)
	}
	exe := buildFaultInjectExe(t, "chrome.exe", false)
	pid, _ := startFaultInjectBrowser(t, svc, sb.ID, profile, exe)

	// 模拟外部已结束该浏览器（创建时间匹配的原进程已不存在）。
	_ = killPID(pid)
	p004WaitDead(t, pid)

	if err := svc.CloseBrowser(context.Background(), sb.ID); err != nil {
		t.Fatalf("confirmed-exited browser should close cleanly: %v", err)
	}
	pidFile := filepath.Join(svc.Paths.BrowserDir(sb.ID), browserPIDFile)
	if p004FileExists(pidFile) {
		t.Fatal("PID record should be removed after confirmed exit")
	}
}
