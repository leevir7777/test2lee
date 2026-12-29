package main

// features.go 是 0.4.22 新增分页的命令行入口：流量、用量、会话、线路、内核。
// 工作台能做的都在这里能查能改，方便在远程终端里核对。

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/sbx"
)

// humanBytes 把字节数写成易读的形式。流量按十进制换算，与工作台一致。
func humanBytes(n uint64) string {
	const unit = 1000
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := uint64(unit), 0
	for v := n / unit; v >= unit; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), "KMGTPE"[exp])
}

func runTraffic(svc *sbx.Service, args []string) error {
	days := 7
	var positional []string
	for _, arg := range args {
		if strings.HasPrefix(arg, "--days=") {
			parsed, err := strconv.Atoi(strings.TrimPrefix(arg, "--days="))
			if err != nil || parsed <= 0 || parsed > 90 {
				return fmt.Errorf("usage: sbx traffic <id|name> [--days=N]")
			}
			days = parsed
			continue
		}
		positional = append(positional, arg)
	}
	if len(positional) != 1 {
		return fmt.Errorf("usage: sbx traffic <id|name> [--days=N]")
	}
	sb, err := svc.Sandbox(positional[0])
	if err != nil {
		return err
	}
	report, err := svc.Traffic(sb.ID)
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintf(w, "出口\t%s\n", report.Egress)
	fmt.Fprintf(w, "今天\t↑%s  ↓%s\n", humanBytes(report.Today.UpBytes), humanBytes(report.Today.DownBytes))
	fmt.Fprintf(w, "总计\t↑%s  ↓%s\n", humanBytes(report.Total.UpBytes), humanBytes(report.Total.DownBytes))
	if report.Shared {
		fmt.Fprintf(w, "共用\t同一出口的沙箱共用流量（%d 个沙箱）\n", report.Sandboxes)
	}
	fmt.Fprintln(w, "\n日期\t↑上行\t↓下行")
	start := len(report.Days) - days
	if start < 0 {
		start = 0
	}
	for _, day := range report.Days[start:] {
		fmt.Fprintf(w, "%s\t%s\t%s\n", day.Day, humanBytes(day.UpBytes), humanBytes(day.DownBytes))
	}
	return w.Flush()
}

func runUsage(svc *sbx.Service, args []string) error {
	days := sbx.UsageDefaultDays
	var positional []string
	for _, arg := range args {
		if strings.HasPrefix(arg, "--days=") {
			parsed, err := strconv.Atoi(strings.TrimPrefix(arg, "--days="))
			if err != nil || parsed <= 0 || parsed > 90 {
				return fmt.Errorf("usage: sbx usage <id|name> [--days=N]")
			}
			days = parsed
			continue
		}
		positional = append(positional, arg)
	}
	if len(positional) != 1 {
		return fmt.Errorf("usage: sbx usage <id|name> [--days=N]")
	}
	sb, err := svc.Sandbox(positional[0])
	if err != nil {
		return err
	}
	report, err := svc.Usage(sb.ID, days)
	if err != nil {
		return err
	}
	if !report.Running {
		fmt.Println("沙箱未运行：会话记录在沙箱里，启动沙箱后再看用量")
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintf(w, "最近 %d 天\t输入 %d\t输出 %d\t缓存写入 %d\t缓存读取 %d\t合计 %d\t消息 %d\t会话 %d\n",
		report.Days, report.Totals.InputTokens, report.Totals.OutputTokens, report.Totals.CacheCreationTokens,
		report.Totals.CacheReadTokens, report.Totals.TotalTokens, report.Totals.Messages, report.Sessions)
	if report.Totals.Messages == 0 {
		fmt.Println("暂无用量数据：在沙箱里用过一次 Claude Code 之后这里才有记录")
		return w.Flush()
	}
	fmt.Fprintln(w, "\n日期\t输入\t输出\t缓存写入\t缓存读取")
	for _, day := range report.Daily {
		fmt.Fprintf(w, "%s\t%d\t%d\t%d\t%d\n", day.Day, day.InputTokens, day.OutputTokens, day.CacheCreationTokens, day.CacheReadTokens)
	}
	fmt.Fprintln(w, "\n模型\t合计\t消息")
	for _, model := range report.Models {
		fmt.Fprintf(w, "%s\t%d\t%d\n", model.Model, model.TotalTokens, model.Messages)
	}
	return w.Flush()
}

func runSessions(svc *sbx.Service, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: sbx sessions <id|name> | sbx sessions group <id|name> <名称> | sbx sessions assign <id|name> <会话> [--group 会话组] | sbx sessions export <id|name> <会话...> | sbx sessions import <id|name> <会话包> | sbx sessions packs")
	}
	switch args[0] {
	case "group":
		if len(args) != 3 {
			return fmt.Errorf("usage: sbx sessions group <id|name> <名称>")
		}
		sb, err := svc.Sandbox(args[1])
		if err != nil {
			return err
		}
		group, err := svc.CreateSessionGroup(sb.ID, args[2], "")
		if err != nil {
			return err
		}
		fmt.Printf("会话组已创建：%s（%s）\n", group.Name, group.ID)
		return nil
	case "assign":
		group, positional := takeOption(args[1:], "--group")
		if len(positional) != 2 {
			return fmt.Errorf("usage: sbx sessions assign <id|name> <会话> [--group 会话组]")
		}
		sb, err := svc.Sandbox(positional[0])
		if err != nil {
			return err
		}
		groupID := group
		if group != "" {
			report, err := svc.Sessions(sb.ID, true)
			if err != nil {
				return err
			}
			for _, g := range report.Groups {
				if g.Name == group || g.ID == group {
					groupID = g.ID
				}
			}
			if groupID == group && !strings.HasPrefix(group, "sgrp_") {
				return fmt.Errorf("没有这个会话组：%s", group)
			}
		}
		if err := svc.AssignSession(sb.ID, positional[1], groupID); err != nil {
			return err
		}
		fmt.Println("会话已归类")
		return nil
	case "export":
		if len(args) < 3 {
			return fmt.Errorf("usage: sbx sessions export <id|name> <会话...>")
		}
		sb, err := svc.Sandbox(args[1])
		if err != nil {
			return err
		}
		pack, err := svc.ExportSessions(sb.ID, args[2:])
		if err != nil {
			return err
		}
		fmt.Printf("会话包已导出：%d 个会话，%s\n%s\n", pack.Sessions, humanBytes(uint64(pack.Bytes)), pack.Path)
		return nil
	case "import":
		if len(args) != 3 {
			return fmt.Errorf("usage: sbx sessions import <id|name> <会话包>")
		}
		sb, err := svc.Sandbox(args[1])
		if err != nil {
			return err
		}
		pack, err := svc.ImportSessions(sb.ID, args[2])
		if err != nil {
			return err
		}
		fmt.Printf("会话包已导入：%d 个会话（冲突副本 %d 个）\n", pack.Imported, pack.Conflicted)
		return nil
	case "packs":
		packs, err := svc.ListSessionPacks()
		if err != nil {
			return err
		}
		w := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
		fmt.Fprintln(w, "ID\t会话\t大小\t来源沙箱\t创建时间")
		for _, pack := range packs {
			fmt.Fprintf(w, "%s\t%d\t%s\t%s\t%s\n", pack.ID, pack.Sessions, humanBytes(uint64(pack.Bytes)), pack.SandboxID, pack.CreatedAt)
		}
		return w.Flush()
	}
	if len(args) != 1 {
		return fmt.Errorf("usage: sbx sessions <id|name>")
	}
	sb, err := svc.Sandbox(args[0])
	if err != nil {
		return err
	}
	report, err := svc.Sessions(sb.ID, true)
	if err != nil {
		return err
	}
	if !report.Running {
		fmt.Println("沙箱未运行：会话文件在沙箱里，启动沙箱后再看会话")
	} else if len(report.Sessions) == 0 {
		fmt.Println("没有会话：在沙箱里用过 Claude Code 之后这里才有记录")
	} else {
		w := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
		fmt.Fprintln(w, "会话\t项目\t会话组\t更新时间\t大小\t标题")
		for _, session := range report.Sessions {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", session.ID, session.Project, session.Group, session.UpdatedAt, humanBytes(uint64(session.Bytes)), session.Title)
		}
		w.Flush()
	}
	if len(report.Groups) > 0 {
		w := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
		fmt.Fprintln(os.Stdout, "\n会话组\t会话数")
		for _, group := range report.Groups {
			fmt.Fprintf(w, "%s\t%d\n", group.Name, group.Count)
		}
		w.Flush()
	}
	return nil
}

type lineCommands interface {
	Sandbox(string) (*sbx.Sandbox, error)
	Lines(string) (sbx.LinesReport, error)
	AddLine(string, string) (sbx.LinesReport, error)
	RemoveLine(string, string) (sbx.LinesReport, error)
	SelectLine(context.Context, string, string, func(string)) (sbx.LinesReport, error)
	RestartSandboxNetwork(context.Context, string, string) (sbx.LinesReport, error)
	SetLineMode(string, string) (sbx.LinesReport, error)
}

const restartNetworkUsage = "usage: sandbox lines restart-network <sandbox> <expected-egress-id>"

// A missing precondition must never be filled from a previous selection.
// Reject it before opening the service, and at the command boundary too.
func checkNetworkRestartArgs(args []string) error {
	if len(args) == 0 || args[0] != "restart-network" {
		return nil
	}
	if len(args) != 3 {
		return errors.New(restartNetworkUsage)
	}
	for _, arg := range args[1:] {
		if v := strings.TrimSpace(arg); v == "" || strings.HasPrefix(v, "-") || strings.ContainsAny(arg, "\r\n\x00") {
			return errors.New(restartNetworkUsage)
		}
	}
	return nil
}

func runLines(svc lineCommands, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: sbx lines <id|name> | sbx lines add|remove <id|name> <出口> | sbx lines select <id|name> <出口> | sbx lines mode <id|name> manual|auto\n%s", restartNetworkUsage)
	}
	if err := checkNetworkRestartArgs(args); err != nil {
		return err
	}
	switch args[0] {
	case "add", "remove", "select", "restart-network":
		if len(args) != 3 {
			return fmt.Errorf("usage: sbx lines %s <id|name> <出口>", args[0])
		}
		sb, err := svc.Sandbox(args[1])
		if err != nil {
			return err
		}
		var report sbx.LinesReport
		switch args[0] {
		case "add":
			report, err = svc.AddLine(sb.ID, args[2])
		case "remove":
			report, err = svc.RemoveLine(sb.ID, args[2])
		default:
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			if args[0] == "restart-network" {
				report, err = svc.RestartSandboxNetwork(ctx, sb.ID, args[2])
			} else {
				report, err = svc.SelectLine(ctx, sb.ID, args[2], logf)
			}
		}
		if err != nil {
			return err
		}
		return printLines(report)
	case "mode":
		if len(args) != 3 {
			return fmt.Errorf("usage: sbx lines mode <id|name> manual|auto")
		}
		sb, err := svc.Sandbox(args[1])
		if err != nil {
			return err
		}
		report, err := svc.SetLineMode(sb.ID, args[2])
		if err != nil {
			return err
		}
		return printLines(report)
	}
	if len(args) != 1 {
		return fmt.Errorf("usage: sbx lines <id|name>")
	}
	sb, err := svc.Sandbox(args[0])
	if err != nil {
		return err
	}
	report, err := svc.Lines(sb.ID)
	if err != nil {
		return err
	}
	return printLines(report)
}

func printLines(report sbx.LinesReport) error {
	w := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintf(w, "选择方式\t%s\n", report.Mode)
	switch report.RouteState {
	case "verified":
		fmt.Fprintln(w, "运行线路\t已核验")
	case "stopped":
		fmt.Fprintln(w, "运行线路\t已停止，仅显示保存的配置")
	default:
		fmt.Fprintln(w, "运行线路\t尚未核验")
	}
	if len(report.Lines) == 0 {
		fmt.Fprintln(w, "线路池为空")
		return w.Flush()
	}
	fmt.Fprintln(w, "\n出口\t名称\t标签\t已选\t到期")
	for _, line := range report.Lines {
		active := ""
		if line.Active {
			active = "✔"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", line.EgressID, line.Name, line.Label, active, line.Expires)
	}
	return w.Flush()
}

func runEngine(svc *sbx.Service, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: sbx engine <id|name> | sbx engine use <id|name> <provider> [version]")
	}
	if args[0] == "use" {
		if len(args) < 3 || len(args) > 4 {
			return fmt.Errorf("usage: sbx engine use <id|name> <provider> [version]")
		}
		sb, err := svc.Sandbox(args[1])
		if err != nil {
			return err
		}
		version := ""
		if len(args) == 4 {
			version = args[3]
		}
		report, err := svc.SelectEngine(sb.ID, args[2], version)
		if err != nil {
			return err
		}
		return printEngines(report)
	}
	if len(args) != 1 {
		return fmt.Errorf("usage: sbx engine <id|name>")
	}
	sb, err := svc.Sandbox(args[0])
	if err != nil {
		return err
	}
	report, err := svc.Engines(sb.ID)
	if err != nil {
		return err
	}
	return printEngines(report)
}

func printEngines(report sbx.EngineReport) error {
	w := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintf(w, "代理内核\t%s %s\n\n", report.ProxyKernel.Name, report.ProxyKernel.Version)
	fmt.Fprintln(w, "内核\t版本\t品牌\t来源\t选用")
	for _, engine := range report.Engines {
		selected := ""
		if engine.Selected {
			selected = "✔"
		}
		fmt.Fprintf(w, "%s\t%s\t%s %s\t%s\t%s\n", engine.Provider, engine.Version, engine.Brand, engine.BrandVersion, engine.Source, selected)
	}
	return w.Flush()
}

// runNodes shows the line pool as the Clash kernel sees it and switches or
// probes a node. Only mihomo has nodes: sing-box is one egress per process.
func runNodes(svc *sbx.Service, args []string) error {
	usage := "usage: sbx nodes <id|name> | sbx nodes select <id|name> <节点> | sbx nodes test <id|name>"
	if len(args) == 0 {
		return errors.New(usage)
	}
	switch args[0] {
	case "select", "test":
		_, positional := takeFlag(args[1:], "--all")
		if args[0] == "select" && len(positional) != 2 || args[0] == "test" && len(positional) != 1 {
			return errors.New(usage)
		}
		sb, err := svc.Sandbox(positional[0])
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		var report sbx.NodesReport
		if args[0] == "select" {
			report, err = svc.SelectNode(ctx, sb.ID, positional[1], logf)
		} else {
			report, err = svc.TestNodes(ctx, sb.ID, logf)
		}
		if err != nil {
			return err
		}
		return printNodes(report)
	}
	if len(args) != 1 {
		return errors.New(usage)
	}
	sb, err := svc.Sandbox(args[0])
	if err != nil {
		return err
	}
	report, err := svc.Nodes(sb.ID)
	if err != nil {
		return err
	}
	return printNodes(report)
}

func printNodes(report sbx.NodesReport) error {
	w := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	state := "未运行"
	if report.Running {
		state = "运行中"
	}
	fmt.Fprintf(w, "代理内核\t%s\t%s\n", report.Kernel, state)
	if report.Kernel != sbx.KernelClash {
		fmt.Fprintln(w, "sing-box 内核没有节点可选：每条线路一个进程，用 sbx lines 换线路")
		if report.Message != "" {
			fmt.Fprintln(w, report.Message)
		}
		return w.Flush()
	}
	fmt.Fprintf(w, "节点组\t%s\t当前 %s\n\n", report.Group, report.Selected)
	if len(report.Nodes) == 0 {
		fmt.Fprintln(w, "线路池为空：先 sbx lines add <id|name> <出口>")
		return w.Flush()
	}
	fmt.Fprintln(w, "节点\t类型\t服务器\t延迟\t生效")
	for _, node := range report.Nodes {
		active := ""
		if node.Active {
			active = "✔"
		}
		delay := "-"
		if node.Delay > 0 {
			delay = fmt.Sprintf("%dms", node.Delay)
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", node.Name, node.Type, node.Server, delay, active)
	}
	if report.Message != "" {
		fmt.Fprintln(w, report.Message)
	}
	return w.Flush()
}

func runKernel(svc *sbx.Service, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: sbx kernel <id|name> | sbx kernel use <id|name> singbox|clash")
	}
	if args[0] == "use" {
		if len(args) != 3 {
			return fmt.Errorf("usage: sbx kernel use <id|name> singbox|clash")
		}
		sb, err := svc.Sandbox(args[1])
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		report, err := svc.SetKernel(ctx, sb.ID, args[2], logf)
		if err != nil {
			return err
		}
		return printNodes(report)
	}
	if len(args) != 1 {
		return fmt.Errorf("usage: sbx kernel <id|name>")
	}
	sb, err := svc.Sandbox(args[0])
	if err != nil {
		return err
	}
	kernel, err := svc.Kernel(sb.ID)
	if err != nil {
		return err
	}
	label := "sing-box（每条线路一个进程）"
	if kernel == sbx.KernelClash {
		label = "mihomo（一个进程装整池节点，可切节点）"
	}
	fmt.Printf("%s\t%s\n", kernel, label)
	return nil
}
