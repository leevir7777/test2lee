package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/leevir7777/Lee-sandbox/internal/claudeinject"
)

// runClaudeDesktopMaintenance handles explicit audit, local MSIX import and
// legacy repair flags. No maintenance runs automatically during launch.
// The returned positional arguments are passed to the normal sandbox launch
// path; handled=true means the command has already produced its output.
func runClaudeDesktopMaintenance(args []string) (positionals []string, handled bool, err error) {
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		fmt.Printf(`sbx claude-desktop <id|name>
sbx claude-desktop --audit [--json]
sbx claude-desktop --import-msix <本机文件.msix> [--json]
sbx claude-desktop --repair-legacy [--backup-root DIR] [--dry-run | --force-stop]
仅导入已核验的 Claude Desktop %s 官方完整 x64 MSIX 到 Lee Sandbox 独立目录，不修改 Windows 安装。
`, claudeinject.OfficialMSIXVersion)
		return nil, true, nil
	}
	var (
		jsonOut                          bool
		forceStop, dryRun                bool
		audit                            bool
		repair                           bool
		revert                           bool
		backupRoot                       string
		importPath                       string
		importRequested, backupRequested bool
	)
	positionals = make([]string, 0, len(args))

	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--import-msix" || strings.HasPrefix(arg, "--import-msix="):
			if importRequested {
				return nil, true, fmt.Errorf("指定一个 --import-msix 文件即可")
			}
			importRequested = true
			if arg == "--import-msix" {
				if i+1 >= len(args) || strings.HasPrefix(args[i+1], "-") {
					return nil, true, fmt.Errorf("--import-msix 需要本机 .msix 文件路径")
				}
				i++
				importPath = args[i]
			} else {
				importPath = strings.TrimPrefix(arg, "--import-msix=")
			}
			if strings.TrimSpace(importPath) == "" {
				return nil, true, fmt.Errorf("--import-msix 需要本机 .msix 文件路径")
			}
		case arg == "--audit":
			audit = true
		case arg == "--repair-legacy":
			repair = true
		case arg == "--revert":
			revert = true
		case arg == "--force-stop":
			forceStop = true
		case arg == "--dry-run":
			dryRun = true
		case arg == "--json":
			jsonOut = true
		case arg == "--backup-root":
			backupRequested = true
			if i+1 >= len(args) || strings.HasPrefix(args[i+1], "--") {
				return nil, true, fmt.Errorf("--backup-root requires a directory")
			}
			backupRoot = args[i+1]
			i++
		case strings.HasPrefix(arg, "--backup-root="):
			backupRequested = true
			backupRoot = strings.TrimPrefix(arg, "--backup-root=")
		case strings.HasPrefix(arg, "-"):
			return nil, true, fmt.Errorf("unknown claude-desktop option: %s", arg)
		default:
			positionals = append(positionals, arg)
		}
	}

	if importRequested {
		if len(positionals) != 0 || repair || revert || audit || backupRequested || forceStop || dryRun {
			return nil, true, fmt.Errorf("--import-msix 只能与 --json 一起使用，不能同时指定沙箱、审计、修复或 --force-stop")
		}
		receipt, importErr := claudeinject.ImportOfficialMSIX(importPath)
		if importErr != nil {
			return nil, true, importErr
		}
		if jsonOut {
			return nil, true, json.NewEncoder(os.Stdout).Encode(receipt)
		}
		action := "已导入"
		if receipt.AlreadyPresent {
			action = "已存在，未改动"
		}
		fmt.Printf("Claude Desktop %s · %s · 已核验 Anthropic 签名及 %d 个文件。仅供 Lee Sandbox 使用，Windows 原安装未更改。\n", receipt.Version, action, receipt.Files)
		return nil, true, nil
	}
	if (forceStop || dryRun) && (!repair || len(positionals) > 0 || forceStop && dryRun) {
		return nil, true, fmt.Errorf("--force-stop or --dry-run requires --repair-legacy without a sandbox ID and cannot be combined")
	}
	if (repair || revert || audit) && len(positionals) > 0 {
		return nil, true, fmt.Errorf("maintenance commands do not accept sandbox IDs")
	}
	if audit && (repair || revert) {
		return nil, true, fmt.Errorf("--audit cannot be combined with --repair-legacy/--revert")
	}
	if repair && revert {
		return nil, true, fmt.Errorf("--repair-legacy and --revert are mutually exclusive")
	}

	if audit {
		a, auditErr := claudeinject.AuditInstall()
		if jsonOut {
			b, _ := json.MarshalIndent(a, "", "  ")
			fmt.Println(string(b))
			return nil, true, auditErr
		}
		printClaudeAudit(a)
		return nil, true, auditErr
	}

	if repair || revert {
		if backupRoot == "" {
			backupRoot = claudeinject.DefaultLegacyBackupRoot()
		}
		install, locErr := claudeinject.Locate()
		if locErr != nil {
			return nil, true, locErr
		}
		if forceStop {
			fmt.Fprintln(os.Stderr, "警告：此操作会请求关闭当前用户和 Windows 会话内共用此安装的所有 Claude Desktop 窗口，包括其他沙箱。等待 8 秒后可能强制终止仍在运行的进程。无法确认未保存的工作是否已写入。")
		}
		receipt, repairErr := install.RepairLegacyInstallWithOptions(claudeinject.RepairOptions{BackupRoot: backupRoot, ForceStop: forceStop, DryRun: dryRun})
		if jsonOut && receipt != nil {
			b, _ := json.MarshalIndent(receipt, "", "  ")
			fmt.Println(string(b))
		} else if receipt != nil {
			printRepairReceipt(receipt)
		}
		if repairErr != nil {
			return nil, true, repairErr
		}
		if receipt != nil && receipt.Error != "" {
			return nil, true, fmt.Errorf("%s", receipt.Error)
		}
		return nil, true, nil
	}

	return positionals, false, nil
}

func printClaudeAudit(a *claudeinject.InstallAudit) {
	if a == nil {
		fmt.Println("Claude Desktop audit unavailable")
		return
	}
	fmt.Printf("installed: %v\n", a.Installed)
	if !a.Installed {
		fmt.Printf("locate_error: %s\n", a.LocateError)
		return
	}
	fmt.Printf("version: %s\n", a.Version)
	fmt.Printf("exe: %s\n", a.Exe.Path)
	fmt.Printf("exe_sha256: %s\n", a.Exe.SHA256)
	fmt.Printf("exe_signature: %s valid=%v\n", a.ExeSignatureStatus, a.ExeSignatureValid)
	if a.ExeSignatureError != "" {
		fmt.Printf("exe_signature_error: %s\n", a.ExeSignatureError)
	}
	fmt.Printf("app_asar: %s\n", a.AppASAR.Path)
	fmt.Printf("app_asar_sha256: %s\n", a.AppASAR.SHA256)
	fmt.Printf("asar_original: %v (known=%v)\n", a.ASAROriginal, a.ASAROriginalKnown)
	fmt.Printf("asar_injected: %v (known=%v)\n", a.ASARInjected, a.ASARInjectedKnown)
	fmt.Printf("asar_expected_sha256: %s\n", a.ExpectedASARHash)
	fmt.Printf("legacy_cs_cjs: exists=%v matches_embedded=%v sha256=%s\n", a.LegacyCSCjs, a.CSCjsMatchesEmbedded, a.CSCjs.SHA256)
	fmt.Printf("legacy_exe_orig: exists=%v signature_valid=%v sha256=%s\n", a.LegacyExeOrig, a.ExeOrigSignatureValid, a.ExeOrig.SHA256)
	fmt.Printf("legacy_asar_upstream: exists=%v matches_contract=%v sha256=%s\n", a.LegacyAsarUpstream, a.UpstreamMatchesContract, a.UpstreamASAR.SHA256)
	fmt.Printf("repairable_asar=%v repairable_exe=%v removable_cs_cjs=%v\n", a.ASARRepairable, a.ExeRepairable, a.CSCjsRemovable)
	for _, note := range a.Notes {
		fmt.Printf("note: %s\n", note)
	}
}

func printRepairReceipt(r *claudeinject.RepairReceipt) {
	writeRepairSummary(os.Stdout, r)
}

func writeRepairSummary(out io.Writer, r *claudeinject.RepairReceipt) {
	if r == nil {
		fmt.Fprintln(out, "repair completed with no receipt")
		return
	}
	if len(r.StoppedPIDs) > 0 {
		fmt.Fprintf(out, "stopped_pids: %v\n", r.StoppedPIDs)
	}
	if len(r.CloseRequestedPIDs) > 0 {
		fmt.Fprintf(out, "close_requested_pids: %v\n", r.CloseRequestedPIDs)
	}
	if len(r.ExitedWithoutForcePIDs) > 0 {
		fmt.Fprintf(out, "exited_without_force_pids: %v\n", r.ExitedWithoutForcePIDs)
	}
	if len(r.ForcedPIDs) > 0 {
		fmt.Fprintf(out, "forced_pids: %v\n", r.ForcedPIDs)
	}
	if r.BackupRoot != "" {
		fmt.Fprintf(out, "backup_root: %s\n", r.BackupRoot)
	}
	if len(r.Actions) == 0 && r.Error == "" {
		fmt.Fprintln(out, "no eligible legacy files required repair")
	}
	for _, action := range r.Actions {
		line := fmt.Sprintf("%s: %s %s", action.Status, action.Type, action.Path)
		if action.BackupPath != "" {
			line += " -> backup " + action.BackupPath
		}
		if action.Detail != "" {
			line += " (" + action.Detail + ")"
		}
		fmt.Fprintln(out, line)
	}
	if r.Error != "" {
		fmt.Fprintf(out, "error: %s\n", r.Error)
	}
}
