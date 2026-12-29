package sbx

import (
	"encoding/csv"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// UsageAggregate is a cross-sandbox usage summary with optional filters.
type UsageAggregate struct {
	Days      int            `json:"days"`
	Project   string         `json:"project,omitempty"`
	Model     string         `json:"model,omitempty"`
	Totals    UsageTotals    `json:"totals"`
	Daily     []UsageDay     `json:"daily"`
	Models    []UsageModel   `json:"models"`
	Projects  []UsageProject `json:"projects"`
	Sandboxes []usagePerBox  `json:"sandboxes"`
	// Collected is the number of sandboxes whose local usage index was read
	// successfully (a genuine zero is still "collected"). Uncollected counts
	// stopped/failed sandboxes that could not be read. HasData distinguishes a
	// real zero-total window from a collection failure.
	Collected   int  `json:"collected"`
	Uncollected int  `json:"uncollected"`
	HasData     bool `json:"has_data"`
	// Availability is one of data|empty|uncollected|stale.
	Availability string `json:"availability"`
	// Stale is true when the response is a persisted offline snapshot because
	// no live collection succeeded.
	Stale     bool   `json:"stale,omitempty"`
	Note      string `json:"note"`
	SampledAt string `json:"sampled_at"`
}

type usagePerBox struct {
	Unavailable bool        `json:"unavailable,omitempty"`
	SandboxID   string      `json:"sandbox_id"`
	SandboxName string      `json:"sandbox_name"`
	Running     bool        `json:"running"`
	Totals      UsageTotals `json:"totals"`
}

// AggregateUsage sums usage across all sandboxes, optionally filtering by day
// range (days), project directory substring, and model name.
func (s *Service) AggregateUsage(days int, projectFilter, modelFilter string) (UsageAggregate, error) {
	return s.aggregateUsageAt(days, projectFilter, modelFilter, time.Now(), s.runtime.Script)
}

func (s *Service) aggregateUsageAt(days int, projectFilter, modelFilter string, at time.Time, read func(*Sandbox, string) (string, error)) (UsageAggregate, error) {
	if days <= 0 {
		days = UsageDefaultDays
	}
	if days > 90 {
		days = 90
	}
	agg := UsageAggregate{Days: days, Project: strings.TrimSpace(projectFilter), Model: strings.TrimSpace(modelFilter), Daily: usageDaysAt(days, time.UTC, at), Models: []UsageModel{}, Projects: []UsageProject{}, Sandboxes: []usagePerBox{}, SampledAt: at.UTC().Format(time.RFC3339Nano)}
	agg.Note = "跨沙箱按 UTC 自然日汇总，单个沙箱按其本地日期统计。用量来自 Claude Code 会话记录的输入、输出、缓存写入和读取，仅供趋势参考。未运行的沙箱无法读取本地记录。"
	all, err := s.Store.ListSandboxes()
	if err != nil {
		return agg, err
	}
	byDay := map[string]UsageTotals{}
	byModel := map[string]UsageTotals{}
	byProject := map[string]UsageTotals{}
	for _, sb := range all {
		item := usagePerBox{SandboxID: sb.ID, SandboxName: sb.Name, Running: sb.Status == StatusRunning}
		var rep UsageReport
		if item.Running {
			out, readErr := read(sb, usageScript(days))
			if readErr != nil {
				item.Unavailable = true
			} else {
				rep = aggregateUsageAt(sb, strings.Split(out, "\n"), days, agg.Project, agg.Model, at, time.UTC)
			}
		} else {
			item.Unavailable = true
		}
		if item.Unavailable {
			agg.Uncollected++
		} else {
			agg.Collected++
			item.Totals = rep.Totals
			agg.Totals = agg.Totals.add(rep.Totals)
			for _, d := range rep.Daily {
				byDay[d.Day] = byDay[d.Day].add(d.UsageTotals)
			}
			for _, m := range rep.Models {
				byModel[m.Model] = byModel[m.Model].add(m.UsageTotals)
			}
			for _, p := range rep.Projects {
				byProject[p.Project] = byProject[p.Project].add(p.UsageTotals)
			}
		}
		agg.Sandboxes = append(agg.Sandboxes, item)
	}
	for i := range agg.Daily {
		agg.Daily[i].UsageTotals = byDay[agg.Daily[i].Day]
	}
	for m, sum := range byModel {
		agg.Models = append(agg.Models, UsageModel{Model: m, UsageTotals: sum})
	}
	sort.Slice(agg.Models, func(i, j int) bool { return agg.Models[i].TotalTokens > agg.Models[j].TotalTokens })
	for p, sum := range byProject {
		agg.Projects = append(agg.Projects, UsageProject{Project: p, UsageTotals: sum})
	}
	sort.Slice(agg.Projects, func(i, j int) bool { return agg.Projects[i].TotalTokens > agg.Projects[j].TotalTokens })
	agg.HasData = agg.Totals.Messages > 0 || agg.Totals.TotalTokens > 0
	agg.Availability = usageAvailability(agg.Collected, agg.Uncollected, agg.HasData)
	if agg.Uncollected > 0 && agg.Collected > 0 {
		agg.Availability = "partial"
		agg.Note = fmt.Sprintf("仅采集到 %d 个沙箱，另有 %d 个未采集。", agg.Collected, agg.Uncollected) + agg.Note
	}
	if agg.Collected > 0 && agg.Uncollected == 0 {
		if err := s.saveUsageSnapshot(agg); err != nil {
			agg.Note += " 离线快照保存失败。"
		}
	}
	return agg, nil
}

// usageAvailability classifies the collection state for the UI:
// "uncollected" when nothing was read, "empty" for a genuine zero window,
// "data" when tokens/messages were present.
func usageAvailability(collected, uncollected int, hasData bool) string {
	switch {
	case collected == 0 && uncollected > 0:
		return "uncollected"
	case hasData:
		return "data"
	default:
		return "empty"
	}
}

// filterUsageLines aggregates only usage lines matching project/model filters.
func filterUsageLines(sb *Sandbox, out string, days int, projectFilter, modelFilter string) UsageReport {
	return aggregateUsageAt(sb, strings.Split(out, "\n"), days, projectFilter, modelFilter, time.Now(), usageLocation(sb))
}

// GenerateUsageExport writes the current aggregate (or one sandbox) to CSV
// under Roaming/exports and returns the path.
func (s *Service) GenerateUsageExport(days int, projectFilter, modelFilter, sandboxID string) (string, error) {
	dir := filepath.Join(s.Paths.Roaming, "exports")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	path := filepath.Join(dir, "usage-"+nowCompact()+"-"+randomHex(6)+".csv")
	f, err := os.CreateTemp(dir, ".usage-*")
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close(); _ = os.Remove(f.Name()) }()
	w := csv.NewWriter(f)
	if sandboxID != "" {
		rep, err := s.usageFiltered(sandboxID, days, projectFilter, modelFilter)
		if err != nil {
			return "", err
		}
		if !rep.Running {
			return "", fmt.Errorf("沙箱已停止，无法导出实时数据")
		}
		_ = w.Write([]string{"sandbox_id", "day", "input_tokens", "output_tokens", "cache_creation_tokens", "cache_read_tokens", "total_tokens", "messages"})
		for _, d := range rep.Daily {
			_ = w.Write([]string{rep.SandboxID, d.Day, fmt.Sprint(d.InputTokens), fmt.Sprint(d.OutputTokens), fmt.Sprint(d.CacheCreationTokens), fmt.Sprint(d.CacheReadTokens), fmt.Sprint(d.TotalTokens), fmt.Sprint(d.Messages)})
		}
		_ = w.Write([]string{"# model", "", "", "", "", "", "", ""})
		for _, m := range rep.Models {
			_ = w.Write([]string{"model:" + m.Model, "", fmt.Sprint(m.InputTokens), fmt.Sprint(m.OutputTokens), fmt.Sprint(m.CacheCreationTokens), fmt.Sprint(m.CacheReadTokens), fmt.Sprint(m.TotalTokens), fmt.Sprint(m.Messages)})
		}
	} else {
		agg, err := s.UsageOrSnapshot(days, projectFilter, modelFilter)
		if err == nil && agg.Availability == "uncollected" {
			return "", fmt.Errorf("本次查询未采集到数据，暂无匹配的离线快照")
		}
		if err != nil {
			return "", err
		}
		_ = w.Write([]string{"sandbox_id", "day", "input_tokens", "output_tokens", "cache_creation_tokens", "cache_read_tokens", "total_tokens", "messages"})
		for _, box := range agg.Sandboxes {
			if box.Unavailable {
				_ = w.Write([]string{box.SandboxID, "(未采集)", "", "", "", "", "", ""})
				continue
			}
			_ = w.Write([]string{box.SandboxID, "(summary " + box.SandboxName + ")", fmt.Sprint(box.Totals.InputTokens), fmt.Sprint(box.Totals.OutputTokens), fmt.Sprint(box.Totals.CacheCreationTokens), fmt.Sprint(box.Totals.CacheReadTokens), fmt.Sprint(box.Totals.TotalTokens), fmt.Sprint(box.Totals.Messages)})
		}
		for _, d := range agg.Daily {
			_ = w.Write([]string{"", d.Day, fmt.Sprint(d.InputTokens), fmt.Sprint(d.OutputTokens), fmt.Sprint(d.CacheCreationTokens), fmt.Sprint(d.CacheReadTokens), fmt.Sprint(d.TotalTokens), fmt.Sprint(d.Messages)})
		}
		for _, m := range agg.Models {
			_ = w.Write([]string{"model:" + m.Model, "", fmt.Sprint(m.InputTokens), fmt.Sprint(m.OutputTokens), fmt.Sprint(m.CacheCreationTokens), fmt.Sprint(m.CacheReadTokens), fmt.Sprint(m.TotalTokens), fmt.Sprint(m.Messages)})
		}
		for _, p := range agg.Projects {
			_ = w.Write([]string{"project:" + p.Project, "", fmt.Sprint(p.InputTokens), fmt.Sprint(p.OutputTokens), fmt.Sprint(p.CacheCreationTokens), fmt.Sprint(p.CacheReadTokens), fmt.Sprint(p.TotalTokens), fmt.Sprint(p.Messages)})
		}
		_ = w.Write([]string{"# " + agg.Note, "", "", "", "", "", "", ""})
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return "", err
	}
	op := s.BeginOp("usage-export", sandboxID, "导出用量 CSV")
	s.FinishOp(op, nil, path)
	return path, nil
}
