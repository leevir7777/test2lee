// Command sbx provides administration and access to already-running environments.
// Only the native desktop can start a sandbox or its managed applications.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/sbx"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		message := err.Error()
		if !strings.HasPrefix(message, "sbx: ") {
			message = "sbx: " + message
		}
		fmt.Fprintln(os.Stderr, message)
		os.Exit(1)
	}
}

func logf(s string) { fmt.Println(s) }

// Set only by the native Apple Silicon build. A device check must never
// open the workspace database or invoke CLI startup and reconciliation.
var runMacCheck func([]string) error

// takeOption pulls "--name value" or "--name=value" out of args wherever it
// stands and returns its value with the arguments that are left.
func takeOption(args []string, name string) (value string, rest []string) {
	rest = make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == name && i+1 < len(args):
			value = args[i+1]
			i++
		case strings.HasPrefix(args[i], name+"="):
			value = strings.TrimPrefix(args[i], name+"=")
		default:
			rest = append(rest, args[i])
		}
	}
	return value, rest
}

// Only strip an optional value for recognized workspace flags. Do not
// dispatch bare commands such as "delete=..." by their prefix.
func workspaceEntry(arg string) bool {
	switch arg {
	case "shell", "claude", "--no-start":
		return true
	}
	flagName, _, _ := strings.Cut(arg, "=")
	switch flagName {
	case "--env", "--environment", "-e", "--id", "-C", "--workdir", "--cwd":
		return true
	}
	return false
}

func run(args []string) error {
	if len(args) == 0 {
		return usage()
	}
	if args[0] == "mac-check" && runMacCheck != nil {
		return runMacCheck(args[1:])
	}
	if args[0] == "--claude-sandbox" {
		var err error
		args, err = claudeSandboxArgs(args[1:])
		if err != nil {
			return err
		}
		if args[0] == "help" {
			_, err = fmt.Fprintln(os.Stderr, claudeSandboxUsage)
			return err
		}
	}
	switch args[0] {
	case "__lee-terminal":
		if len(args) != 2 {
			return errors.New("终端启动参数无效")
		}
		return sbx.RunTerminalSession(args[1])
	case "tasks":
		if len(args) > 1 && args[1] == "start" {
			return sbx.ErrDesktopRequired
		}
	case "lines":
		if err := checkNetworkRestartArgs(args[1:]); err != nil {
			return err
		}
	case sbx.BrowserLocaleWorker, "task-worker", "serve", "create", "start", "restart", "rebuild", "restore":
		return sbx.ErrDesktopRequired
	case "completion":
		return printCompletion(args[1:])
	case "browser":
		// Reject a missing target before opening state or dispatching a launch.
		if len(args) < 2 || len(args) > 3 || strings.TrimSpace(args[1]) == "" ||
			strings.HasPrefix(strings.TrimSpace(args[1]), "--") || (len(args) == 3 && args[2] != "--check" && args[2] != "--check-all") {
			return fmt.Errorf("usage: sbx browser <id|name> [--check|--check-all]")
		}
		if len(args) == 3 {
			// A browser check launches a real headless process. Keep a safe JSON failure.
			report := sbx.BrowserCheck{State: "incomplete", Phase: "authorization", ErrorClass: "desktop_required", Error: sbx.ErrDesktopRequired.Error(), Pages: []sbx.BrowserCheckPage{}}
			if err := json.NewEncoder(os.Stdout).Encode(report); err != nil {
				return err
			}
		}
		return sbx.ErrDesktopRequired
	case "__complete":
		if len(args) > 1 && args[1] == "local-dirs" {
			return completeLocalPaths(args[2:])
		}
		// Tab completion cannot create a profile, prune history, reconcile
		// jobs, migrate data or start WSL. No usable state means no entries.
		svc, err := sbx.OpenForCompletion()
		if err != nil {
			return nil
		}
		defer svc.Close()
		return listEnvironments(svc, args)
	case "version", "--version":
		return runVersionCLI(args[1:])
	case "egress":
		return runEgress(args[1:])
	case "help", "-h", "--help":
		return usage()
	case "worker":
		return sbx.ErrDesktopRequired
	case "claude-desktop":
		positionals, handled, err := runClaudeDesktopMaintenance(args[1:])
		if err != nil {
			return err
		}
		if handled {
			return nil
		}
		if len(positionals) != 1 {
			return fmt.Errorf("usage: sbx claude-desktop <id|name> | sbx claude-desktop --import-msix FILE.msix [--json] | sbx claude-desktop --audit | sbx claude-desktop --repair-legacy [--backup-root DIR] [--dry-run | --force-stop] | sbx claude-desktop --revert")
		}
		return sbx.ErrDesktopRequired
	}
	svc, err := sbx.OpenCLI()
	if err != nil {
		return err
	}
	defer svc.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	if args[0] == "recover" {
		return runRecovery(svc, args[1:])
	}
	if svc.StateDBRecoveryRequired() {
		return fmt.Errorf("状态数据库需要恢复，请运行 sandbox recover")
	}
	if workspaceEntry(args[0]) {
		return runWorkspace(ctx, svc, args)
	}
	switch args[0] {
	case "envs":
		return listEnvironments(svc, args)
	case "status", "doctor", "rename", "backups", "backup", "projects", "tasks", "prefs":
		return runAdminCLI(ctx, svc, args)
	}
	switch args[0] {
	case "ssh-protection":
		if len(args) != 2 {
			return fmt.Errorf("usage: sandbox ssh-protection status|enable|restore-legacy")
		}
		switch args[1] {
		case "status":
			v, e := svc.Store.LoginProtection()
			if e == nil {
				fmt.Printf("Windows DPAPI: %t\n", v)
			}
			return e
		case "enable":
			return svc.Store.SetLoginProtection(true)
		case "restore-legacy":
			return svc.Store.SetLoginProtection(false)
		default:
			return fmt.Errorf("expected status, enable or restore-legacy")
		}
	case "list", "ls":
		return list(svc)
	case "traffic":
		return runTraffic(svc, args[1:])
	case "usage":
		return runUsage(svc, args[1:])
	case "sessions":
		return runSessions(svc, args[1:])
	case "lines":
		return runLines(svc, args[1:])
	case "engine":
		return runEngine(svc, args[1:])
	case "nodes":
		return runNodes(svc, args[1:])
	case "kernel":
		return runKernel(svc, args[1:])
	case "stop", "delete":
		if len(args) != 2 {
			return fmt.Errorf("usage: sbx %s <id|name>", args[0])
		}
		if args[0] == "stop" {
			return svc.Stop(ctx, args[1], logf)
		}
		return svc.Delete(ctx, args[1], logf)
	case "ssh":
		user, rest := takeOption(args[1:], "--user")
		printOnly, positional := takeFlag(rest, "--print")
		if len(positional) != 1 {
			return fmt.Errorf("usage: sbx ssh <id|name> [--user workspace|root] [--print]")
		}
		access, err := svc.LoginAccess(positional[0], user)
		if err != nil {
			return err
		}
		if printOnly {
			fmt.Println(access.Command)
			return nil
		}
		return svc.Runtime().SSH(access).Run()

	}
	return usage()
}

// takeFlag reports whether a valueless flag such as "--print" is among args,
// and returns the arguments that are left.
func takeFlag(args []string, name string) (present bool, rest []string) {
	for _, a := range args {
		if a == name {
			present = true
			continue
		}
		rest = append(rest, a)
	}
	return present, rest
}

func runEgress(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: sbx egress add <vless link> [--name name] | sbx egress list")
	}
	svc, err := sbx.OpenCLI()
	if err != nil {
		return err
	}
	defer svc.Close()
	switch args[0] {
	case "add":
		// "-" names standard input as the link source. The flag package stops
		// at the first non-flag argument, so it is taken out before parsing.
		rest := args[1:]
		link := ""
		for i, a := range rest {
			if a == "-" {
				link, rest = "-", append(rest[:i:i], rest[i+1:]...)
				break
			}
		}
		fs := flag.NewFlagSet("egress add", flag.ContinueOnError)
		name := fs.String("name", "", "name of the egress; the link's label by default")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if link == "" && fs.NArg() == 1 {
			link = fs.Arg(0)
		}
		if link == "-" {
			// A share link carries characters every shell treats specially;
			// reading it from standard input keeps it intact.
			data, err := io.ReadAll(os.Stdin)
			if err != nil {
				return err
			}
			link = strings.TrimSpace(string(data))
		}
		if link == "" || fs.NArg() > 1 {
			return fmt.Errorf("usage: sbx egress add <vless link|-> [--name name]")
		}
		e, err := svc.AddEgress(*name, link)
		if err != nil {
			return err
		}
		fmt.Printf("id: %s  name: %s\n", e.ID, e.Name)
		return nil
	case "check":
		if len(args) != 2 {
			return fmt.Errorf("usage: sbx egress check <id>")
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		result, err := svc.CheckManualEgress(ctx, args[1])
		if err != nil {
			return err
		}
		if !result.OK {
			fmt.Printf("egress %s is not reachable: %s\n", args[1], result.Error)
			os.Exit(2)
		}
		fmt.Printf("%s  %s %s %s  %s  %s\n", result.IP, result.Country, result.Region, result.City, result.Timezone, result.Organization)
		return nil
	case "list", "ls":
		items, err := svc.ListEgresses()
		if err != nil {
			return err
		}
		w := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
		fmt.Fprintln(w, "ID\tNAME\tCREATED")
		for _, e := range items {
			fmt.Fprintf(w, "%s\t%s\t%s\n", e.ID, e.Name, e.CreatedAt)
		}
		return w.Flush()
	}
	return fmt.Errorf("unknown egress command %q", args[0])
}

func list(svc *sbx.Service) error {
	items, err := svc.List()
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tNAME\tSTATUS\tEGRESS\tERROR")
	for _, sb := range items {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", sb.ID, sb.Name, sb.Status, sb.EgressLabel, sb.LastError)
	}
	return w.Flush()
}

func usage() error {
	_, err := fmt.Fprintln(os.Stderr, strings.TrimSpace(`
Usage: sbx <command> [arguments]
  envs [--json]                          list environments
  [shell|claude] --env <id|name> [-C /workspace/path] [--no-start] [-- args...]
  Start environments and managed browsers in the Lee Sandbox desktop window.
  status | doctor [--json]               check workspace health
  doctor --guest-network [--json]        check active WSL firewall and agent membership
  doctor --sync-guest-network [--json]   refresh stale agents within the existing firewall rules
  recover [--repair-active]              inspect or repair a committed DB pointer
  completion powershell|bash|zsh         print shell completion
  completion powershell --install|--uninstall --profile <absolute profile.ps1>
                                        only edit the specified user profile

  egress add <vless link> [--name name]   record an egress
  egress list                            list egresses
  list                                   list sandboxes
  traffic <id|name> [--days=N]           show egress traffic by day
  usage <id|name> [--days=N]             show Claude Code token usage
  sessions <id|name>                     list Claude Code sessions and groups
  sessions group|assign|export|import    manage session groups and session packs
  lines <id|name>                        show the line pool
  lines add|remove|select|mode           manage the line pool
  lines restart-network <sandbox> <expected-egress-id>
                                        restart the current route without changing its selection mode
  engine <id|name>                       show installed browser engines
  engine use <id|name> <provider>        switch the browser engine
  nodes <id|name>                        show the line pool as nodes (mihomo)
  nodes select|test <id|name> [节点]     switch or probe a node
  kernel <id|name>                       show the host proxy kernel
  kernel use <id|name> singbox|clash     switch the host proxy kernel
  stop|delete <id|name>                 stop or delete a sandbox
  ssh-protection status|enable|restore-legacy  protect SSH passwords with Windows DPAPI
  ssh <id|name> [--user workspace|root] [--print]                enter the sandbox over SSH
  shell <id|name>                        open a shell in the sandbox
  claude <id|name>                       start Claude Code in the sandbox
  claude-desktop --audit [--json]         read-only audit of original signature/ASAR/legacy files
  claude-desktop --import-msix FILE.msix [--json]  verify and import an approved official x64 package into Lee only
  claude-desktop --repair-legacy [--backup-root DIR] [--dry-run | --force-stop]
                                         explicitly back up and restore verified legacy files
  claude-desktop --revert                compatibility alias for --repair-legacy`)+"\n")
	return err
}
