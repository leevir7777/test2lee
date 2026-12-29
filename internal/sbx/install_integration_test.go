//go:build windows

package sbx

// install_integration_test.go 是 N22 要求的「Windows + 真实 WSL2」集成套件。
// 它不使用注入的假 Observer：开头真实探测 wsl.exe、wsl --status、系统重启
// 挂起、WSL 计算服务与 CPU 虚拟化；条件不满足时 t.Skip 并在输出中明确打印
// BLOCKED 原因（本机无可用 WSL 时这是预期结果，不是产品缺陷，也不计为 PASS）。
//
// 在满足条件的机器上，它验证：预置的 restart_pending 标记在真实 WSL2 可用、
// 无挂起重启时经 CheckEnv / VerifyWSLAfterRestart 收敛清除。
//
// 单独运行：
//
//	go test ./internal/sbx/ -count=1 -run 'TestIntegrationWSL' -v
//
// 默认 `go test ./...` 也会编译并运行本文件；环境不满足时测试为 SKIP，
// 不会让默认测试失败。

import (
	"context"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/wsl2"
)

// wslIntegrationPreflight 做真实 WSL2 + 虚拟化可用性检查，返回解析到的版本
// 与一组不满足原因。reason 非空时调用方应 SKIP/BLOCKED。
func wslIntegrationPreflight(t *testing.T) (string, []string) {
	t.Helper()

	if runtime.GOOS != "windows" {
		return "", []string{"当前不是 Windows（GOOS=" + runtime.GOOS + "），Windows+WSL 集成套件不适用"}
	}

	if _, err := exec.LookPath("wsl.exe"); err != nil {
		return "", []string{"PATH 中找不到 wsl.exe：WSL 尚未安装（或未加入 PATH）"}
	}

	// 1) wsl --version：确认 WSL 包本身可执行并解析版本。
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	versionOut, versionErr := exec.CommandContext(ctx, "wsl.exe", "--version").CombinedOutput()
	cancel()
	versionText := decodeConsoleOutput(versionOut)
	version := ""
	if versionErr != nil {
		return "", []string{"wsl --version 执行失败：" + firstLines(versionText, 3) +
			"（" + versionErr.Error() + "）"}
	}
	if m := wslVersionRe.FindStringSubmatch(versionText); len(m) > 1 {
		version = m[1]
	}

	// 2) wsl --status：可选组件/内核是否真正就绪（装完未重启时这里会失败）。
	if !wslStatusOK() {
		return version, []string{"wsl --status 不正常：WSL 可选组件/内核可能未启用，或系统等待重启"}
	}

	// 3) 系统是否有挂起的重启（CBS / Windows Update）。
	if systemRebootPending() {
		return version, []string{"系统存在挂起的重启变更（CBS/Windows Update RebootPending），WSL2 尚未随重启生效"}
	}

	// 4) WSL 计算服务：vmcompute（旧版）或 WSLService（商店版 WSL）。
	if !wsl2.Available() {
		return version, []string{"wsl2.Available()=false：HCS/vmcompute 或 WSLService 不可用，无法真正启动 WSL2 虚拟机"}
	}

	// 5) CPU 虚拟化固件开关。查询失败不阻断：wsl --status 与计算服务检查
	// 已经是更权威的运行态判据，这里只在“确定未启用且 Hyper-V 未运行”时拦截。
	if !virtualizationFirmwareEnabled() {
		return version, []string{"CPU 虚拟化未在固件/BIOS 启用（VirtualizationFirmwareEnabled=false）且 Hyper-V 未运行"}
	}

	return version, nil
}

// virtualizationFirmwareEnabled 通过 CIM 查询固件虚拟化开关与 Hyper-V 运行态。
// 任何查询错误都保守返回 true（不因为诊断脚本自身失败而误 BLOCK 一台实际
// 可用的机器）。
func virtualizationFirmwareEnabled() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
		"$p = Get-CimInstance Win32_Processor | Select-Object -First 1; "+
			"$c = Get-CimInstance Win32_ComputerSystem; "+
			"if ($p) { Write-Output ('fw=' + $p.VirtualizationFirmwareEnabled) }; "+
			"if ($c) { Write-Output ('hyper=' + $c.HypervisorPresent) }").Output()
	if err != nil {
		return true
	}
	s := strings.ToLower(string(out))
	firmwareDisabled := strings.Contains(s, "fw=false")
	hypervisorRunning := strings.Contains(s, "hyper=true")
	if firmwareDisabled && !hypervisorRunning {
		return false
	}
	return true
}

// TestIntegrationWSLRestartFlagConverges 在真实 WSL2 可用的 Windows 机器上
// 验证：预置 restart_pending 标记后，CheckEnv 与 VerifyWSLAfterRestart 都能
// 观察到真实可用状态并收敛清除标记。环境不满足时 t.Skip 并打印 BLOCKED 原因。
func TestIntegrationWSLRestartFlagConverges(t *testing.T) {
	version, reasons := wslIntegrationPreflight(t)
	if len(reasons) > 0 {
		t.Skipf("BLOCKED: Windows+WSL2 真实集成环境不满足（%s）。"+
			" N22 真实重启标记收敛需在已安装 WSL2、启用虚拟化且无挂起重启的 Windows 机器运行；"+
			"当前为无可用 WSL 的开发/CI 机时，本 SKIP 是预期的环境阻断，不代表功能 PASS，也不是产品缺陷。",
			strings.Join(reasons, "；"))
	}
	t.Logf("real WSL2 preflight OK: version=%q", version)

	// 场景 A：上次安装发起、等待重启；重启后真实 WSL 已就绪。
	p := Paths{Local: t.TempDir()}
	saveSetupState(p, SetupState{
		WSLInstallStarted: true,
		RestartRequired:   true,
		WSLPhase:          "restart_pending",
	})

	env := CheckEnv(p)
	if !env.WSL.Installed || !env.WSL.Usable {
		t.Fatalf("preflight 已通过但 CheckEnv 报告不可用: %+v (restartPending=%v)", env.WSL, env.RestartPending)
	}
	if env.RestartPending {
		t.Fatalf("真实 WSL2 可用时 RestartPending 应收敛为 false，got %+v", env)
	}
	st := loadSetupState(p)
	if st.RestartRequired || st.WSLInstallStarted || st.WSLPhase != "" {
		t.Fatalf("重启/安装标记未清除: %+v", st)
	}
	if version != "" && st.WSLVersion != version {
		t.Fatalf("WSLVersion = %q, want %q", st.WSLVersion, version)
	}

	// 场景 B：用户在等待重启状态下手动点“重新检测”。
	saveSetupState(p, SetupState{RestartRequired: true, WSLPhase: "restart_pending"})
	env2, err := VerifyWSLAfterRestart(p)
	if err != nil {
		t.Fatalf("VerifyWSLAfterRestart 返回错误（真实 WSL 已就绪）: %v", err)
	}
	if !env2.WSL.Usable || env2.RestartPending {
		t.Fatalf("VerifyWSLAfterRestart 后状态未收敛: %+v", env2)
	}
	st2 := loadSetupState(p)
	if st2.RestartRequired || st2.WSLInstallStarted || st2.WSLPhase != "" {
		t.Fatalf("VerifyWSLAfterRestart 后标记仍存在: %+v", st2)
	}
}
