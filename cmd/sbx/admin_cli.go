package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/leevir7777/Lee-sandbox/internal/sbx"
)

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

func runVersionCLI(args []string) error {
	asJSON, _ := takeFlag(args, "--json")
	if asJSON {
		return printJSON(map[string]any{"version": sbx.BuildVersion, "product": "Lee Sandbox"})
	}
	fmt.Println(sbx.BuildVersion)
	return nil
}

func runAdminCLI(ctx context.Context, svc *sbx.Service, args []string) error {
	switch args[0] {
	case "status":
		asJSON, _ := takeFlag(args[1:], "--json")
		list, err := svc.ListWithMeta()
		if err != nil {
			return err
		}
		eg, _ := svc.ListEgressViews()
		diag := svc.Diagnostics(ctx)
		payload := map[string]any{
			"version": sbx.BuildVersion, "sandboxes": list, "egresses": len(eg),
			"components": diag.Components, "suggestions": len(diag.Suggestions), "prefs": svc.PrefsWithInfo().Prefs,
		}
		if asJSON {
			return printJSON(payload)
		}
		fmt.Printf("version: %s\n", sbx.BuildVersion)
		fmt.Printf("egresses: %d  suggestions: %d\n", len(eg), len(diag.Suggestions))
		for _, c := range diag.Components {
			fmt.Printf("%s\t%s\t%s\t%s\n", c.Name, c.Status, c.Version, c.Detail)
		}
		for _, sb := range list {
			fmt.Printf("%s\t%s\t%s\t%v\n", sb.ID, sb.Name, sb.Status, sb.Tags)
		}
		return nil
	case "doctor":
		asJSON, rest := takeFlag(args[1:], "--json")
		checkNetwork, rest := takeFlag(rest, "--guest-network")
		syncNetwork, rest := takeFlag(rest, "--sync-guest-network")
		if checkNetwork || syncNetwork {
			if len(rest) != 0 || checkNetwork && syncNetwork {
				return fmt.Errorf("usage: sbx doctor [--guest-network | --sync-guest-network] [--json]")
			}
			rep, err := svc.CheckGuestNetwork(ctx, syncNetwork)
			if asJSON {
				if e := printJSON(rep); e != nil {
					return e
				}
			} else {
				fmt.Printf("WSL 运行中 %d，服务就绪 %d，规则已核实 %d，待同步 %d，已更新 %d\n", rep.Running, rep.Ready, rep.VerifiedRules, rep.Stale, rep.Updated)
			}
			return err
		}
		rep := svc.Diagnostics(ctx)
		if asJSON {
			if err := printJSON(rep); err != nil {
				return err
			}
		} else {
			for _, c := range rep.Components {
				fmt.Printf("%s: %s (%s) %s\n", c.Name, c.Status, c.Version, c.Detail)
			}
			for _, s := range rep.Suggestions {
				fmt.Printf("- %s\n", s)
			}
		}
		if len(rep.Suggestions) > 0 && !asJSON {
			return fmt.Errorf("诊断发现 %d 个待处理项（退出码 1）；在管理页执行修复或运行 sbx doctor --json", len(rep.Suggestions))
		}
		return nil
	case "rename":
		if len(args) != 3 {
			return fmt.Errorf("usage: sbx rename <id|name> <new-name>")
		}
		sb, err := svc.RenameSandbox(args[1], args[2])
		if err != nil {
			return err
		}
		fmt.Printf("%s renamed to %s\n", sb.ID, sb.Name)
		return nil
	case "restart", "rebuild", "restore":
		return sbx.ErrDesktopRequired
	case "backups":
		if len(args) != 2 {
			return fmt.Errorf("usage: sbx backups <id|name>")
		}
		list, err := svc.ListBackups(args[1])
		if err != nil {
			return err
		}
		for _, b := range list {
			fmt.Printf("%s\t%s\t%s\t%d\n", b.ID, b.Name, b.CreatedAt, b.Bytes)
		}
		return nil
	case "backup":
		if len(args) != 2 {
			return fmt.Errorf("usage: sbx backup <id|name>")
		}
		b, err := svc.Backup(ctx, args[1], logf)
		if err != nil {
			return err
		}
		fmt.Printf("backup: %s\n", b.ID)
		return nil
	case "projects":
		return runProjectsCLI(ctx, svc, args[1:])
	case "tasks":
		return runTasksCLI(ctx, svc, args[1:])
	case "prefs":
		if len(args) < 2 || args[1] == "get" {
			return printJSON(svc.PrefsWithInfo().Prefs)
		}
		if args[1] == "set" {
			p := svc.PrefsWithInfo().Prefs
			var positional []string
			var v string
			for i := 2; i < len(args); i++ {
				switch args[i] {
				case "--close", "--language", "--theme", "--timezone", "--locale":
					if i+1 >= len(args) {
						return fmt.Errorf("missing value for %s", args[i])
					}
					v = args[i+1]
					i++
					switch args[i-1] {
					case "--close":
						p.CloseBehavior = v
					case "--language":
						p.Language = v
					case "--theme":
						p.Theme = v
					case "--timezone":
						p.DefaultTimezone = v
					case "--locale":
						p.DefaultLocale = v
					}
				case "--launch-at-login":
					p.LaunchAtLogin = true
				case "--no-launch-at-login":
					p.LaunchAtLogin = false
				default:
					positional = append(positional, args[i])
				}
			}
			_ = positional
			view, err := svc.UpdatePrefs(p)
			if err != nil {
				return err
			}
			return printJSON(view.Prefs)
		}
		return fmt.Errorf("usage: sbx prefs get | sbx prefs set [--close ask|tray|exit] [--language zh-CN|en-US] [--theme light|auto|dark] [--timezone TZ] [--locale LOC] [--launch-at-login|--no-launch-at-login]")
	}
	return nil
}

func runProjectsCLI(ctx context.Context, svc *sbx.Service, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: sbx projects list [sandbox] | create <sandbox> <name> <path> | open <id> | rebind <id> <new-path> [--from <old-path>] | delete <id>")
	}
	switch args[0] {
	case "list":
		sid := ""
		if len(args) > 1 {
			sid = args[1]
		}
		for _, p := range svc.ListProjects(sid) {
			fmt.Printf("%s\t%s\t%s\t%s\n", p.ID, p.SandboxID, p.Name, p.GuestPath)
		}
		return nil
	case "create":
		if len(args) != 4 {
			return fmt.Errorf("usage: sbx projects create <sandbox> <name> <path>")
		}
		p, err := svc.CreateProject(ctx, args[1], args[2], args[3], "")
		if err != nil {
			return err
		}
		fmt.Printf("%s\t%s\n", p.ID, p.GuestPath)
		return nil
	case "open":
		if len(args) != 2 {
			return fmt.Errorf("usage: sbx projects open <id>")
		}
		p, err := svc.OpenProject(ctx, args[1])
		if err != nil {
			return err
		}
		fmt.Println(p.GuestPath)
		return nil
	case "rebind":
		if len(args) != 3 && (len(args) != 5 || args[3] != "--from") {
			return fmt.Errorf("usage: sbx projects rebind <id> <new-path> [--from <old-path>]")
		}
		expected := ""
		if len(args) == 5 {
			expected = args[4]
		} else {
			for _, item := range svc.ListProjects("") {
				if item.ID == args[1] {
					expected = item.GuestPath
					break
				}
			}
			if expected == "" {
				return sbx.ErrNotFound
			}
		}
		p, err := svc.RebindProject(ctx, args[1], expected, args[2])
		if err != nil {
			return err
		}
		fmt.Println(p.GuestPath)
		return nil
	case "delete":
		if len(args) != 2 {
			return fmt.Errorf("usage: sbx projects delete <id>")
		}
		return svc.DeleteProject(ctx, args[1], false)
	}
	return fmt.Errorf("unknown projects command %q", args[0])
}

func runTasksCLI(ctx context.Context, svc *sbx.Service, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: sbx tasks list <sandbox> | start <sandbox> --prompt text [--cwd dir] [--kind claude|shell] | cancel <task-id> | show <task-id>")
	}
	switch args[0] {
	case "list":
		if len(args) != 2 {
			return fmt.Errorf("usage: sbx tasks list <sandbox>")
		}
		for _, t := range svc.ListTasks(args[1], false) {
			fmt.Printf("%s\t%s\t%s\t%s\n", t.ID, t.Status, t.Kind, t.Public().Title)
		}
		return nil
	case "start":
		if len(args) < 3 {
			return fmt.Errorf("usage: sbx tasks start <sandbox> --prompt text [--cwd dir] [--kind claude|shell]")
		}
		prompt, rest := takeOption(args[2:], "--prompt")
		cwd, rest := takeOption(rest, "--cwd")
		kind, rest := takeOption(rest, "--kind")
		project, rest := takeOption(rest, "--project")
		session, rest := takeOption(rest, "--session")
		if len(rest) != 0 {
			return fmt.Errorf("unexpected task argument %s", rest[0])
		}
		if kind == "" {
			kind = "claude"
		}
		req := sbx.StartTaskRequest{Kind: kind, Prompt: prompt, Cwd: cwd, ProjectID: project, SessionID: session}
		if kind == "shell" {
			req.Command = prompt
		}
		t, err := svc.StartTask(ctx, args[1], req)
		if err != nil {
			return err
		}
		fmt.Printf("%s\t%s\n", t.ID, t.Status)
		return nil
	case "cancel":
		if len(args) != 2 {
			return fmt.Errorf("usage: sbx tasks cancel <task-id>")
		}
		return svc.CancelTask(ctx, args[1])
	case "show":
		if len(args) != 2 {
			return fmt.Errorf("usage: sbx tasks show <task-id>")
		}
		t, err := svc.GetTask(args[1])
		if err != nil {
			return err
		}
		return printJSON(t.Public())
	case "events":
		if len(args) != 2 {
			return fmt.Errorf("usage: sandbox tasks events <task-id>")
		}
		if _, err := svc.GetTask(args[1]); err != nil {
			return err
		}
		events, err := svc.TaskEvents(args[1])
		if err != nil {
			return err
		}
		return printJSON(events)
	}
	return fmt.Errorf("unknown tasks command %q", args[0])
}

func runDoctorPrecheck() bool { return strings.TrimSpace("") == "" }
