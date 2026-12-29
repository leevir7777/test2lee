package sbx

// usage.go 是 Code Sandbox 0.4.22 的 claudeusageapp：把沙箱里 Claude Code 自己写的
// 会话记录（~/.claude/projects/**/*.jsonl）读出来，按天和模型汇总 token 用量。
// 记录由 Claude Code 落盘，这里只做统计，不改动任何文件。

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

// UsageTotals 是一段时间的 token 用量。
type UsageTotals struct {
	InputTokens         uint64 `json:"input_tokens"`
	OutputTokens        uint64 `json:"output_tokens"`
	CacheCreationTokens uint64 `json:"cache_creation_tokens"`
	CacheReadTokens     uint64 `json:"cache_read_tokens"`
	TotalTokens         uint64 `json:"total_tokens"`
	Messages            int    `json:"messages"`
}

// add 累加一次消息的用量。总 token 与 Claude 控制台的口径一致：输入、输出、
// 缓存写入和缓存读取都算进去。
func (t UsageTotals) add(other UsageTotals) UsageTotals {
	t.InputTokens += other.InputTokens
	t.OutputTokens += other.OutputTokens
	t.CacheCreationTokens += other.CacheCreationTokens
	t.CacheReadTokens += other.CacheReadTokens
	t.TotalTokens = t.InputTokens + t.OutputTokens + t.CacheCreationTokens + t.CacheReadTokens
	t.Messages += other.Messages
	return t
}

// UsageDay 是一天的用量。
type UsageDay struct {
	Day string `json:"day"`
	UsageTotals
}

// UsageModel 是一个模型的用量。
type UsageModel struct {
	Model string `json:"model"`
	UsageTotals
}

// UsageProject 是一个项目目录的用量。
type UsageProject struct {
	Project string `json:"project"`
	UsageTotals
}

// UsageReport 是"用量"分页显示的内容。
type UsageReport struct {
	SandboxID string         `json:"sandbox_id"`
	Egress    string         `json:"egress"`
	Running   bool           `json:"running"`
	Days      int            `json:"days"`
	Sessions  int            `json:"sessions"`
	Totals    UsageTotals    `json:"totals"`
	Daily     []UsageDay     `json:"daily"`
	Models    []UsageModel   `json:"models"`
	Projects  []UsageProject `json:"projects"`
	SampledAt string         `json:"sampled_at"`
}

// UsageDefaultDays 是用量分页默认看的范围。
const UsageDefaultDays = 7

// usageLine 是会话记录里带用量的一行。Claude Code 只把用量写在助手消息上。
type usageLine struct {
	Type      string `json:"type"`
	Timestamp string `json:"timestamp"`
	SessionID string `json:"sessionId"`
	Cwd       string `json:"cwd"`
	Message   struct {
		ID    string `json:"id"`
		Model string `json:"model"`
		Usage struct {
			InputTokens              int64 `json:"input_tokens"`
			OutputTokens             int64 `json:"output_tokens"`
			CacheCreationInputTokens int64 `json:"cache_creation_input_tokens"`
			CacheReadInputTokens     int64 `json:"cache_read_input_tokens"`
		} `json:"usage"`
	} `json:"message"`
}

// usageScript 在沙箱里挑出最近若干天带用量的记录行。范围之外的文件不读，
// 行数也有上限：用量分页只是统计，不该让一个大工程拖住整个工作台。
func usageScript(days int) string {
	// The modification-time prefilter needs a margin for a 25-hour local
	// day. The exact window is applied to every message on the host.
	days++
	return fmt.Sprintf(`root="$HOME/.claude/projects"
[ -d "$root" ] || exit 0
find "$root" -maxdepth 2 -name '*.jsonl' -newermt '-%d days' -print0 2>/dev/null \
  | xargs -0 -r grep -h -e '"usage"' -- 2>/dev/null \
  | grep -E '"type"[[:space:]]*:[[:space:]]*"assistant"' \
  | head -n 20000`, days)
}

// Usage 读一个沙箱的 Claude Code 用量。沙箱没在运行就没有可读的记录。
func (s *Service) Usage(id string, days int) (UsageReport, error) {
	return s.usageFiltered(id, days, "", "")
}

func (s *Service) usageFiltered(id string, days int, project, model string) (UsageReport, error) {
	sb, err := s.get(id)
	if err != nil {
		return UsageReport{}, err
	}
	if days <= 0 {
		days = UsageDefaultDays
	}
	if days > 90 {
		days = 90
	}
	report := UsageReport{SandboxID: sb.ID, Egress: sb.EgressLabel, Days: days, Running: sb.Status == StatusRunning, Daily: []UsageDay{}, Models: []UsageModel{}, Projects: []UsageProject{}, SampledAt: now()}
	if sb.Status != StatusRunning {
		report.Daily = emptyUsageDays(days, usageLocation(sb))
		return report, nil
	}
	out, err := s.runtime.Script(sb, usageScript(days))
	if err != nil {
		return report, fmt.Errorf("sbx: 读取用量失败，请稍后再试：%w", err)
	}
	report = aggregateUsageAt(sb, strings.Split(out, "\n"), days, project, model, time.Now(), usageLocation(sb))
	return report, nil
}

func usageLocation(sb *Sandbox) *time.Location {
	if loc, err := time.LoadLocation(sb.Timezone); err == nil {
		return loc
	}
	return time.UTC
}

func emptyUsageDays(days int, loc *time.Location) []UsageDay {
	return usageDaysAt(days, loc, time.Now())
}

// Work on date labels, independent of DST shifts and nonexistent local
// wall-clock times. Convert instants to the requested zone before bucketing.
func usageDaysAt(days int, loc *time.Location, at time.Time) []UsageDay {
	out := make([]UsageDay, 0, days)
	y, m, d := at.In(loc).Date()
	today := time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
	for i := days - 1; i >= 0; i-- {
		out = append(out, UsageDay{Day: today.AddDate(0, 0, -i).Format("2006-01-02")})
	}
	return out
}

// aggregateUsage 把记录行汇总成报表。同一条消息在记录里只出现一次，但导入的会话
// 包可能带来重复行，这里按会话与消息 id 去重后再相加。
func aggregateUsage(sb *Sandbox, lines []string, days int) UsageReport {
	return aggregateUsageAt(sb, lines, days, "", "", time.Now(), usageLocation(sb))
}

func aggregateUsageAt(sb *Sandbox, lines []string, days int, projectFilter, modelFilter string, at time.Time, loc *time.Location) UsageReport {
	if days <= 0 {
		days = UsageDefaultDays
	}
	days = min(days, 90)
	daily := usageDaysAt(days, loc, at)
	projectFilter = strings.TrimSpace(projectFilter)
	modelFilter = strings.ToLower(strings.TrimSpace(modelFilter))
	byDay := map[string]UsageTotals{}
	byModel := map[string]UsageTotals{}
	byProject := map[string]UsageTotals{}
	var totals UsageTotals
	sessions := map[string]bool{}
	seen := map[[2]string]bool{}
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var item usageLine
		if err := json.Unmarshal([]byte(line), &item); err != nil || item.Type != "assistant" {
			continue
		}
		ts, err := time.Parse(time.RFC3339Nano, item.Timestamp)
		if err != nil || ts.After(at) {
			continue
		}
		day := ts.In(loc).Format(time.DateOnly)
		if day < daily[0].Day || day > daily[len(daily)-1].Day {
			continue
		}
		if !strings.Contains(strings.TrimSpace(item.Cwd), projectFilter) || !strings.Contains(strings.ToLower(item.Message.Model), modelFilter) {
			continue
		}
		u := item.Message.Usage
		if u.InputTokens <= 0 && u.OutputTokens <= 0 && u.CacheCreationInputTokens <= 0 && u.CacheReadInputTokens <= 0 {
			continue
		}
		if item.Message.ID != "" && item.SessionID != "" {
			key := [2]string{item.SessionID, item.Message.ID}
			if seen[key] {
				continue
			}
			seen[key] = true
		}
		if item.SessionID != "" {
			sessions[item.SessionID] = true
		}
		row := UsageTotals{
			InputTokens:         nonNegative(u.InputTokens),
			OutputTokens:        nonNegative(u.OutputTokens),
			CacheCreationTokens: nonNegative(u.CacheCreationInputTokens),
			CacheReadTokens:     nonNegative(u.CacheReadInputTokens),
			Messages:            1,
		}
		totals = totals.add(row)
		byDay[day] = byDay[day].add(row)
		model := item.Message.Model
		if model == "" {
			model = "未知模型"
		}
		byModel[model] = byModel[model].add(row)
		project := strings.TrimSpace(item.Cwd)
		if project == "" {
			project = "未知项目"
		}
		byProject[project] = byProject[project].add(row)
	}
	report := UsageReport{SandboxID: sb.ID, Egress: sb.EgressLabel, Days: days, Running: true, Sessions: len(sessions), Totals: totals, Daily: daily, Models: []UsageModel{}, Projects: []UsageProject{}, SampledAt: at.UTC().Format(time.RFC3339Nano)}
	for i := range daily {
		daily[i].UsageTotals = byDay[daily[i].Day]
	}
	for model, sum := range byModel {
		report.Models = append(report.Models, UsageModel{Model: model, UsageTotals: sum})
	}
	sort.Slice(report.Models, func(i, j int) bool {
		if report.Models[i].TotalTokens != report.Models[j].TotalTokens {
			return report.Models[i].TotalTokens > report.Models[j].TotalTokens
		}
		return report.Models[i].Model < report.Models[j].Model
	})
	for project, sum := range byProject {
		report.Projects = append(report.Projects, UsageProject{Project: project, UsageTotals: sum})
	}
	sort.Slice(report.Projects, func(i, j int) bool {
		if report.Projects[i].TotalTokens != report.Projects[j].TotalTokens {
			return report.Projects[i].TotalTokens > report.Projects[j].TotalTokens
		}
		return report.Projects[i].Project < report.Projects[j].Project
	})
	return report
}

func nonNegative(n int64) uint64 {
	if n <= 0 {
		return 0
	}
	return uint64(n)
}
