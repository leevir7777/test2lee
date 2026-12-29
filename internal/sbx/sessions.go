package sbx

// sessions.go 是 Code Sandbox 0.4.22 的会话分组与会话迁移：沙箱里 Claude Code 的
// 每个会话就是 ~/.claude/projects/<项目>/<会话 id>.jsonl 一个文件。工作台把它们
// 列出来、按会话组归类，并打成一个会话包（tar.gz + 清单）带到另一个沙箱。
//
// 会话包只能在工作台自己的会话包目录里生成和读取，导入时逐个核对清单，包里出现
// 清单之外的文件就整包拒绝。

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/wsl2"
)

// guestClaudeProjects 是沙箱里 Claude Code 放会话记录的目录。工作区的家目录由
// 引导脚本固定为 /workspace。
const guestClaudeProjects = "/workspace/.claude/projects"

// SessionInfo 是一个 Claude Code 会话。
type SessionInfo struct {
	ID        string `json:"id"`
	Project   string `json:"project"`
	Path      string `json:"path"`
	Title     string `json:"title"`
	UpdatedAt string `json:"updated_at"`
	Bytes     int64  `json:"bytes"`
	GroupID   string `json:"group_id"`
	Group     string `json:"group"`
	Archived  bool   `json:"archived,omitempty"`
}

// SessionGroup 是一个会话组。
type SessionGroup struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Color     string `json:"color"`
	Count     int    `json:"count"`
	CreatedAt string `json:"created_at"`
	UpdatedAt string `json:"updated_at"`
}

// SessionsReport 是"会话"分页显示的内容。
type SessionsReport struct {
	// An in-process follow-up must read the same guest that supplied the
	// index. This handle is neither serialized nor stored in offline caches.
	owner     wslPlacement
	Stale     bool           `json:"stale,omitempty"`
	SandboxID string         `json:"sandbox_id"`
	Egress    string         `json:"egress"`
	Running   bool           `json:"running"`
	Sessions  []SessionInfo  `json:"sessions"`
	Groups    []SessionGroup `json:"groups"`
	SampledAt string         `json:"sampled_at"`
	Query     string         `json:"query,omitempty"`
}

// SessionPackEntry 是会话包里的一条会话。Group/Archived/Title 是导出时
// 快照的宿主侧元数据，导入时用于幂等恢复（旧包没有这些字段也能兼容）。
type SessionPackEntry struct {
	SessionID string `json:"session_id"`
	Project   string `json:"project"`
	Path      string `json:"path"`
	Title     string `json:"title,omitempty"`
	Group     string `json:"group,omitempty"`
	Archived  bool   `json:"archived,omitempty"`
	Conflict  bool   `json:"conflict,omitempty"`
	Bytes     int64  `json:"bytes"`
}

// SessionImportItem 是单个会话文件的导入结果，用于逐项回执。
type SessionImportItem struct {
	SessionID string `json:"session_id"`
	Status    string `json:"status"` // imported | conflict | failed
}

// SessionPack 是一个会话包：一个 tar.gz 和一份清单。
type SessionPack struct {
	PreviewRevision string              `json:"preview_revision,omitempty"`
	ID              string              `json:"id"`
	SandboxID       string              `json:"sandbox_id"`
	Path            string              `json:"path"`
	DownloadURL     string              `json:"download_url,omitempty"`
	Sessions        int                 `json:"sessions"`
	Bytes           int64               `json:"bytes"`
	SHA256          string              `json:"sha256"`
	CreatedAt       string              `json:"created_at"`
	Entries         []SessionPackEntry  `json:"entries"`
	Imported        int                 `json:"imported,omitempty"`
	Conflicted      int                 `json:"conflicted,omitempty"`
	Failed          int                 `json:"failed,omitempty"`
	Results         []SessionImportItem `json:"results,omitempty"`
}

// sessionListScript 列出会话文件并按最近使用排序。每个会话一行，字段之间用
// 0x1f 分隔，标题取自第一条用户消息（标题解析在宿主侧完成）。
func sessionListScript() string {
	return `root=/workspace/.claude/projects
[ -d "$root" ] || exit 0
for d in "$root"/*; do
  [ -d "$d" ] || continue
  proj=$(basename "$d")
  for f in "$d"/*.jsonl; do
    [ -f "$f" ] || continue
    id=$(basename "$f" .jsonl)
    mtime=$(stat -c %Y "$f" 2>/dev/null || echo 0)
    size=$(stat -c %s "$f" 2>/dev/null || echo 0)
    printf '%s\037%s\037%s\037%s\037%s\037' "$proj" "$id" "$mtime" "$size" "$f"
    grep -m1 -e '"type":"user"' -- "$f" 2>/dev/null | cut -c1-400
    printf '\n'
  done
done | sort -t $'\037' -k3,3nr`
}

// Sessions 列出一个沙箱的会话与会话组。沙箱没在运行时只有会话组。
// includeArchived=false 时默认隐藏已归档会话，组计数与列表口径一致；
// 备份/删除等内部流程传 true。
func (s *Service) Sessions(id string, includeArchived bool) (SessionsReport, error) {
	return s.sessions(context.Background(), id, includeArchived)
}

func (s *Service) sessions(ctx context.Context, id string, includeArchived bool) (SessionsReport, error) {
	sb, err := s.get(id)
	if err != nil {
		return SessionsReport{}, err
	}
	up, err := s.runtime.preflightRunning(ctx, sb)
	if err != nil {
		return SessionsReport{}, fmt.Errorf("未能确认 WSL 运行状态：%w", err)
	}
	report := SessionsReport{SandboxID: sb.ID, Egress: sb.EgressLabel, Running: up, Sessions: []SessionInfo{}, Groups: []SessionGroup{}, SampledAt: now()}
	groups, err := s.Store.listSessionGroups(sb.ID)
	if err != nil {
		return report, err
	}
	links, err := s.Store.sessionLinks(sb.ID)
	if err != nil {
		return report, err
	}
	byID := map[string]*SessionGroup{}
	for _, g := range groups {
		byID[g.ID] = g
	}
	key := "session-index:" + sb.ID
	type snapshot struct {
		At    string
		Items []SessionInfo
	}
	var idx snapshot
	if report.Running {
		report.owner, err = s.workspacePlacement(ctx, sb)
		if err != nil {
			return report, err
		}
		out, err := s.runtime.ScriptContext(ctx, sb, sessionListScript())
		if err != nil {
			return report, fmt.Errorf("读取会话失败: %w", err)
		}
		if err := s.confirmWorkspace(ctx, sb, report.owner); err != nil {
			return report, err
		}
		idx = snapshot{now(), parseSessionList(out, links, byID)}
		if strings.TrimSpace(out) != "" && len(idx.Items) == 0 {
			return report, fmt.Errorf("会话清单格式异常，未替换离线索引")
		}
		b, e := json.Marshal(idx)
		if e != nil {
			return report, e
		}
		if e = s.Store.SetSetting(key, string(b)); e != nil {
			return report, e
		}
	} else {
		raw, e := s.Store.Setting(key)
		if e != nil {
			return report, e
		}
		if raw != "" {
			if e = json.Unmarshal([]byte(raw), &idx); e != nil {
				return report, e
			}
			report.Stale = true
			for i := range idx.Items {
				item := &idx.Items[i]
				item.GroupID = links[item.ID]
				item.Group = ""
				if g := byID[item.GroupID]; g != nil {
					item.Group = g.Name
				}
			}
		}
	}
	if idx.At != "" {
		report.SampledAt = idx.At
		report.Sessions = s.applySessionMeta(sb, idx.Items, includeArchived)
	}
	for _, g := range groups {
		item := *g
		for _, session := range report.Sessions {
			if session.GroupID == g.ID {
				item.Count++
			}
		}
		report.Groups = append(report.Groups, item)
	}
	sort.Slice(report.Groups, func(i, j int) bool { return report.Groups[i].CreatedAt < report.Groups[j].CreatedAt })
	return report, nil
}

// parseSessionList 把会话列表脚本的输出解析成会话项，并挂上所属的会话组。
func parseSessionList(out string, links map[string]string, groups map[string]*SessionGroup) []SessionInfo {
	seen := map[string]bool{}
	sessions := []SessionInfo{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		parts := strings.SplitN(line, "\x1f", 6)
		if len(parts) < 5 {
			continue
		}
		mtime, _ := strconv.ParseInt(parts[2], 10, 64)
		size, _ := strconv.ParseInt(parts[3], 10, 64)
		item := SessionInfo{Project: parts[0], ID: parts[1], Path: parts[4], Bytes: size}
		item.UpdatedAt = time.Unix(mtime, 0).UTC().Format("2006-01-02T15:04:05Z")
		if len(parts) == 6 {
			item.Title = sessionTitle(parts[5])
		}
		key := item.Project + "/" + item.ID
		if seen[key] {
			continue
		}
		seen[key] = true
		if gid, ok := links[item.ID]; ok {
			item.GroupID = gid
			if g, ok := groups[gid]; ok {
				item.Group = g.Name
			}
		}
		sessions = append(sessions, item)
	}
	return sessions
}

// sessionTitle 从一条用户消息里取出会话标题：消息内容可能是字符串，也可能是
// 内容块数组，只取第一段文字。
func sessionTitle(line string) string {
	line = strings.TrimSpace(line)
	if line == "" {
		return ""
	}
	var item struct {
		Message struct {
			Content json.RawMessage `json:"content"`
		} `json:"message"`
	}
	if err := json.Unmarshal([]byte(line), &item); err != nil {
		return ""
	}
	var text string
	var plain string
	if json.Unmarshal(item.Message.Content, &plain) == nil {
		text = plain
	} else {
		var blocks []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		}
		if json.Unmarshal(item.Message.Content, &blocks) == nil {
			for _, b := range blocks {
				if b.Type == "text" && strings.TrimSpace(b.Text) != "" {
					text = b.Text
					break
				}
			}
		}
	}
	text = strings.Join(strings.Fields(text), " ")
	runes := []rune(text)
	if len(runes) > 80 {
		return string(runes[:80]) + "…"
	}
	return text
}

// ---- 会话组 ----

func (s *Store) listSessionGroups(sandboxID string) ([]*SessionGroup, error) {
	rows, err := s.db.Query(
		`SELECT id, name, color, created_at, updated_at FROM claude_session_groups
		 WHERE sandbox_id = ? ORDER BY created_at, id`, sandboxID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*SessionGroup
	for rows.Next() {
		var g SessionGroup
		if err := rows.Scan(&g.ID, &g.Name, &g.Color, &g.CreatedAt, &g.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, &g)
	}
	return out, rows.Err()
}

func (s *Store) getSessionGroup(sandboxID, groupID string) (*SessionGroup, error) {
	var g SessionGroup
	err := s.db.QueryRow(
		`SELECT id, name, color, created_at, updated_at FROM claude_session_groups
		 WHERE sandbox_id = ? AND id = ?`, sandboxID, groupID).
		Scan(&g.ID, &g.Name, &g.Color, &g.CreatedAt, &g.UpdatedAt)
	if err != nil {
		return nil, ErrNotFound
	}
	return &g, nil
}

// ErrSessionGroupChanged means that a window edited a stale group name.
var ErrSessionGroupChanged = errors.New("会话组已被其他窗口改名，请刷新后重试")

// Acquire the SQLite writer reservation before reading validation state.
// Separate windows can own different Store instances. A process-local mutex
// would not serialize their read/check/write sequences. BEGIN IMMEDIATE also
// avoids upgrading a stale WAL snapshot after another writer has committed.
func (s *Store) withSessionGroupWrite(write func(context.Context, *sql.Conn) error) error {
	if err := s.beginStateWrite(); err != nil {
		return err
	}
	defer s.endStateWrite()
	ctx := context.Background()
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			if _, err := conn.ExecContext(ctx, "ROLLBACK"); err != nil {
				// Never return a connection with an unknown transaction state.
				_ = conn.Raw(func(any) error { return driver.ErrBadConn })
			}
		}
	}()
	if err := write(ctx, conn); err != nil {
		return err
	}
	_, err = conn.ExecContext(ctx, "COMMIT")
	committed = err == nil
	return err
}

// Keep Unicode EqualFold matching, including for existing databases with
// legacy duplicate names. Unrelated groups and their links are never changed.
func checkSessionGroupName(ctx context.Context, conn *sql.Conn, sandboxID, exceptID, name string) error {
	if name == "" {
		return fmt.Errorf("%w: 会话组名称不能为空", ErrInvalid)
	}
	if len([]rune(name)) > 48 {
		return fmt.Errorf("%w: 会话组名称最多 48 个字符", ErrInvalid)
	}
	rows, err := conn.QueryContext(ctx, "SELECT name FROM claude_session_groups WHERE sandbox_id = ? AND id <> ?", sandboxID, exceptID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var existing string
		if err := rows.Scan(&existing); err != nil {
			return err
		}
		if strings.EqualFold(strings.TrimSpace(existing), name) {
			return fmt.Errorf("%w: 会话组「%s」已存在", ErrInvalid, name)
		}
	}
	return rows.Err()
}

func (s *Store) createSessionGroup(g *SessionGroup, sandboxID string) error {
	return s.withSessionGroupWrite(func(ctx context.Context, conn *sql.Conn) error {
		if err := checkSessionGroupName(ctx, conn, sandboxID, "", g.Name); err != nil {
			return err
		}
		_, err := conn.ExecContext(ctx,
			"INSERT INTO claude_session_groups (id, sandbox_id, name, color, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
			g.ID, sandboxID, g.Name, g.Color, g.CreatedAt, g.UpdatedAt)
		return err
	})
}

func sessionGroupForWrite(ctx context.Context, conn *sql.Conn, sandboxID, groupID, expectedName string) (*SessionGroup, error) {
	var g SessionGroup
	err := conn.QueryRowContext(ctx,
		"SELECT id, name, color, created_at, updated_at FROM claude_session_groups WHERE sandbox_id = ? AND id = ?", sandboxID, groupID).
		Scan(&g.ID, &g.Name, &g.Color, &g.CreatedAt, &g.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("%w: 会话组标识无效（%s）", ErrInvalid, groupID)
	}
	if err != nil {
		return nil, err
	}
	if expectedName != "" && g.Name != expectedName {
		return nil, ErrSessionGroupChanged
	}
	return &g, nil
}

// sessionLinks 读出某个沙箱里"会话 → 会话组"的归属。
func (s *Store) sessionLinks(sandboxID string) (map[string]string, error) {
	rows, err := s.db.Query(`SELECT session_id, group_id FROM claude_session_group_links WHERE sandbox_id = ?`, sandboxID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var session, group string
		if err := rows.Scan(&session, &group); err != nil {
			return nil, err
		}
		out[session] = group
	}
	return out, rows.Err()
}

func (s *Store) assignSession(sandboxID, sessionID, groupID string) error {
	return s.withSessionGroupWrite(func(ctx context.Context, conn *sql.Conn) error {
		if groupID == "" {
			_, err := conn.ExecContext(ctx, "DELETE FROM claude_session_group_links WHERE sandbox_id = ? AND session_id = ?", sandboxID, sessionID)
			return err
		}
		if _, err := sessionGroupForWrite(ctx, conn, sandboxID, groupID, ""); err != nil {
			return err
		}
		_, err := conn.ExecContext(ctx,
			"INSERT INTO claude_session_group_links (sandbox_id, session_id, group_id, updated_at) VALUES (?, ?, ?, ?) "+
				"ON CONFLICT(sandbox_id, session_id) DO UPDATE SET group_id = excluded.group_id, updated_at = excluded.updated_at",
			sandboxID, sessionID, groupID, now())
		return err
	})
}

// CreateSessionGroup 新建一个会话组。同一个沙箱里会话组不能重名。
func (s *Service) CreateSessionGroup(id, name, color string) (*SessionGroup, error) {
	sb, err := s.get(id)
	if err != nil {
		return nil, err
	}
	ts := now()
	group := &SessionGroup{ID: "sgrp_" + randomHex(8), Name: strings.TrimSpace(name), Color: normalizeGroupColor(color), CreatedAt: ts, UpdatedAt: ts}
	if err := s.Store.createSessionGroup(group, sb.ID); err != nil {
		return nil, err
	}
	return group, nil
}

// RenameSessionGroup 改会话组的名称或颜色。
func (s *Service) RenameSessionGroup(id, groupID, name, color string) (*SessionGroup, error) {
	return s.RenameSessionGroupIfName(id, groupID, name, color, "")
}

// RenameSessionGroupIfName applies only the supplied changes to the latest
// group. A supplied expectedName must match the name the user actually saw.
func (s *Service) RenameSessionGroupIfName(id, groupID, name, color, expectedName string) (*SessionGroup, error) {
	sb, err := s.get(id)
	if err != nil {
		return nil, err
	}
	var group *SessionGroup
	err = s.Store.withSessionGroupWrite(func(ctx context.Context, conn *sql.Conn) error {
		g, err := sessionGroupForWrite(ctx, conn, sb.ID, groupID, expectedName)
		if err != nil {
			return err
		}
		if trimmed := strings.TrimSpace(name); trimmed != "" && trimmed != g.Name {
			if err := checkSessionGroupName(ctx, conn, sb.ID, groupID, trimmed); err != nil {
				return err
			}
			g.Name = trimmed
		}
		if color != "" {
			g.Color = normalizeGroupColor(color)
		}
		g.UpdatedAt = now()
		_, err = conn.ExecContext(ctx, "UPDATE claude_session_groups SET name = ?, color = ?, updated_at = ? WHERE sandbox_id = ? AND id = ?",
			g.Name, g.Color, g.UpdatedAt, sb.ID, g.ID)
		group = g
		return err
	})
	if err != nil {
		return nil, err
	}
	return group, nil
}

// DeleteSessionGroup 删掉一个会话组；组里的会话本身不动，只是不再归类。
func (s *Service) DeleteSessionGroup(id, groupID string) error {
	return s.DeleteSessionGroupIfName(id, groupID, "")
}

// DeleteSessionGroupIfName removes the group and its links in one transaction.
func (s *Service) DeleteSessionGroupIfName(id, groupID, expectedName string) error {
	sb, err := s.get(id)
	if err != nil {
		return err
	}
	return s.Store.withSessionGroupWrite(func(ctx context.Context, conn *sql.Conn) error {
		if _, err := sessionGroupForWrite(ctx, conn, sb.ID, groupID, expectedName); err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx, "DELETE FROM claude_session_group_links WHERE sandbox_id = ? AND group_id = ?", sb.ID, groupID); err != nil {
			return err
		}
		_, err := conn.ExecContext(ctx, "DELETE FROM claude_session_groups WHERE sandbox_id = ? AND id = ?", sb.ID, groupID)
		return err
	})
}

// AssignSession 把一个会话放进会话组，groupID 为空表示移出。
func (s *Service) AssignSession(id, sessionID, groupID string) error {
	sb, err := s.get(id)
	if err != nil {
		return err
	}
	sessionID, groupID = strings.TrimSpace(sessionID), strings.TrimSpace(groupID)
	if sessionID == "" {
		return fmt.Errorf("%w: 会话标识不能为空", ErrInvalid)
	}
	return s.Store.assignSession(sb.ID, sessionID, groupID)
}

func normalizeGroupColor(color string) string {
	color = strings.ToLower(strings.TrimSpace(color))
	if len(color) != 7 || !strings.HasPrefix(color, "#") {
		return "#6b7280"
	}
	for _, c := range color[1:] {
		if !strings.ContainsRune("0123456789abcdef", c) {
			return "#6b7280"
		}
	}
	return color
}

// ---- 会话包 ----

// SessionPacksDir 是会话包存放的目录。
func (p Paths) SessionPacksDir() string { return filepath.Join(p.Local, "session-packs") }

// ExportSessions 把选中的会话打成一个会话包。包放在会话包目录里，清单记下每条
// 会话的项目、路径和大小，包的摘要用于导入前核对。
func (s *Service) ExportSessions(id string, sessionIDs []string) (SessionPack, error) {
	sb, err := s.get(id)
	if err != nil {
		return SessionPack{}, err
	}
	if sb.Status != StatusRunning {
		return SessionPack{}, fmt.Errorf("%w: 沙箱未运行，先启动沙箱再导出会话", ErrInvalid)
	}
	wanted := map[string]bool{}
	for _, sid := range sessionIDs {
		if sid = strings.TrimSpace(sid); sid != "" {
			wanted[sid] = true
		}
	}
	if len(wanted) == 0 {
		return SessionPack{}, fmt.Errorf("%w: 请选择要导出的会话", ErrInvalid)
	}
	ctx := context.Background()
	owner, err := s.runningWorkspace(ctx, sb)
	if err != nil {
		return SessionPack{}, err
	}
	out, err := s.runtime.Script(sb, sessionListScript())
	if err != nil {
		return SessionPack{}, fmt.Errorf("sbx: 读取会话失败：%w", err)
	}
	all := parseSessionList(out, nil, nil)
	meta := s.loadSessionMeta(sb.ID)
	groupLinks, _ := s.Store.sessionLinks(sb.ID)
	var entries []SessionPackEntry
	for _, session := range all {
		if !wanted[session.ID] {
			continue
		}
		title := session.Title
		archived := false
		if m, ok := meta[session.ID]; ok {
			if m.Title != "" {
				title = m.Title
			}
			archived = m.Archived
		}
		entries = append(entries, SessionPackEntry{
			SessionID: session.ID, Project: session.Project, Path: session.Path,
			Title: title, Archived: archived, Group: groupLinks[session.ID], Bytes: session.Bytes,
		})
		delete(wanted, session.ID)
	}
	if len(wanted) > 0 {
		// 会话会被 Claude Code 清理或改写，不存在时报出来让用户刷新列表。
		missing := make([]string, 0, len(wanted))
		for sid := range wanted {
			missing = append(missing, sid)
		}
		sort.Strings(missing)
		return SessionPack{}, fmt.Errorf("%w: 清单里没有这条会话：%s（会话有变化，请重新运行）", ErrInvalid, strings.Join(missing, ", "))
	}
	if err := s.confirmRunningWorkspace(ctx, sb, owner); err != nil {
		return SessionPack{}, err
	}
	if err := os.MkdirAll(s.Paths.SessionPacksDir(), 0o700); err != nil {
		return SessionPack{}, err
	}
	pack := SessionPack{
		ID:        "spk-" + time.Now().UTC().Format("20060102T150405") + "-" + randomHex(3),
		SandboxID: sb.ID,
		CreatedAt: now(),
		Entries:   entries,
		Sessions:  len(entries),
	}
	pack.Path = filepath.Join(s.Paths.SessionPacksDir(), pack.ID+".tar.gz")
	file, err := os.OpenFile(pack.Path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return SessionPack{}, err
	}
	args := wsl2.Exec(sb.DistroName(), append([]string{"tar", "-C", guestClaudeProjects, "-czf", "-"}, packPaths(entries)...)...)
	cmd, err := wsl2.NewCommand(args...)
	if err != nil {
		file.Close()
		return SessionPack{}, err
	}
	cmd.Stdout = file
	var stderr strings.Builder
	cmd.Stderr = &stderr
	runErr := cmd.Run()
	file.Close()
	if err := s.confirmWorkspace(ctx, sb, owner); err != nil {
		os.Remove(pack.Path)
		return SessionPack{}, err
	}
	if runErr != nil {
		os.Remove(pack.Path)
		return SessionPack{}, fmt.Errorf("sbx: 打包会话失败：%v：%s", runErr, strings.TrimSpace(stderr.String()))
	}
	size, sum, err := fileDigest(pack.Path)
	if err != nil {
		return SessionPack{}, err
	}
	pack.Bytes, pack.SHA256 = size, sum
	if err := writePackManifest(s.Paths.SessionPacksDir(), pack); err != nil {
		return SessionPack{}, err
	}
	return pack, nil
}

// ImportSessions 把一个会话包导入沙箱。包里出现清单之外的文件就整包拒绝；同名
// 会话已存在时保留冲突副本，两份都留着。
func (s *Service) ImportSessions(id, packPath string) (SessionPack, error) {
	return s.importSessions(id, packPath, nil)
}

// ImportSelectedSessions 只导入清单中被显式勾选的会话。selected 为 nil 时
// 表示导入整包；空集合或包含清单外 ID 直接拒绝，避免误导入或静默丢项。
func (s *Service) ImportSelectedSessions(id, packPath string, selected []string, revision ...string) (SessionPack, error) {
	if len(selected) == 0 {
		return SessionPack{}, fmt.Errorf("%w: 没有勾选要导入的会话", ErrInvalid)
	}
	set := make(map[string]bool, len(selected))
	for _, sid := range selected {
		sid = strings.TrimSpace(sid)
		if sid == "" {
			continue
		}
		if !safeSessionID(sid) {
			return SessionPack{}, fmt.Errorf("%w: 会话 ID 非法：%s", ErrInvalid, sid)
		}
		set[sid] = true
	}
	if len(set) == 0 {
		return SessionPack{}, fmt.Errorf("%w: 没有勾选要导入的会话", ErrInvalid)
	}
	return s.importSessions(id, packPath, set, revision...)
}

// safeSessionID bounds the guest-side allowlist to the same character set the
// session filenames use; it is interpolated into a bash case expression.
func safeSessionID(id string) bool {
	if id == "" || len(id) > 128 {
		return false
	}
	for _, r := range id {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.' {
			continue
		}
		return false
	}
	return true
}

// validatePackSelection checks every selected id exists in the manifest and
// returns the sorted allowlist used by the guest import script.
func validatePackSelection(pack SessionPack, selected map[string]bool) ([]string, error) {
	if len(selected) == 0 {
		return nil, fmt.Errorf("%w: 没有勾选要导入的会话", ErrInvalid)
	}
	known := make(map[string]bool, len(pack.Entries))
	for _, e := range pack.Entries {
		known[e.SessionID] = true
	}
	ids := make([]string, 0, len(selected))
	for sid := range selected {
		if !safeSessionID(sid) {
			return nil, fmt.Errorf("%w: 会话 ID 非法：%s", ErrInvalid, sid)
		}
		if !known[sid] {
			return nil, fmt.Errorf("%w: 勾选的会话不在该会话包中：%s", ErrInvalid, sid)
		}
		ids = append(ids, sid)
	}
	sort.Strings(ids)
	return ids, nil
}

func (s *Service) importSessions(id, packPath string, only map[string]bool, revision ...string) (SessionPack, error) {
	sb, err := s.get(id)
	if err != nil {
		return SessionPack{}, err
	}
	if sb.Status != StatusRunning {
		return SessionPack{}, fmt.Errorf("%w: 沙箱未运行，先启动沙箱再导入会话", ErrInvalid)
	}
	unlock, err := s.acquireSandboxOpLock(sb.ID, "import-sessions", "")
	if err != nil {
		return SessionPack{}, err
	}
	defer unlock()
	clean, err := filepath.Abs(strings.TrimSpace(packPath))
	if err != nil {
		return SessionPack{}, fmt.Errorf("%w: 会话包路径无效", ErrInvalid)
	}
	root, err := filepath.Abs(s.Paths.SessionPacksDir())
	if err != nil {
		return SessionPack{}, err
	}
	if !strings.HasPrefix(clean, root+string(filepath.Separator)) {
		return SessionPack{}, fmt.Errorf("%w: 只能导入会话包目录里的会话包", ErrInvalid)
	}
	pack, err := readPackManifest(root, filepath.Base(clean))
	if err != nil {
		return SessionPack{}, err
	}
	size, sum, err := fileDigest(clean)
	if err != nil {
		return SessionPack{}, err
	}
	if pack.SHA256 != "" && pack.SHA256 != sum {
		return SessionPack{}, fmt.Errorf("%w: 会话包与清单不一致，拒绝导入", ErrInvalid)
	}
	pack.Bytes = size
	pack.SandboxID = id

	// Validate the explicit selection before touching the guest or listing
	// the archive, so an out-of-manifest/illegal selection fails without an
	// upload or remote import execution.
	var onlyShell string
	if only != nil {
		ids, verr := validatePackSelection(pack, only)
		if verr != nil {
			return SessionPack{}, verr
		}
		onlyShell = strings.Join(ids, " ")
	}

	if len(revision) > 0 {
		if revision[0] == "" {
			return SessionPack{}, fmt.Errorf("%w: 请先预览会话包", ErrInvalid)
		}
		current, e := s.PreviewSessionPack(sb.ID, filepath.Base(clean))
		if e != nil {
			return SessionPack{}, e
		}
		if current.PreviewRevision != revision[0] || current.SHA256 != sum {
			return SessionPack{}, fmt.Errorf("%w: 会话包或冲突状态已变更，请重新预览", ErrInvalid)
		}
	}
	// 先看包里有什么：只允许清单里的会话文件。
	list, err := tarListFn(sb, clean)
	if err != nil {
		return SessionPack{}, err
	}
	allowed := map[string]bool{}
	for _, e := range pack.Entries {
		name := strings.TrimPrefix(e.Path, guestClaudeProjects+"/")
		if name != e.Project+"/"+e.SessionID+".jsonl" {
			return SessionPack{}, fmt.Errorf("%w: 会话文件与标识不符", ErrInvalid)
		}
		allowed[name] = true
	}
	if len(allowed) != len(pack.Entries) || len(list) != len(allowed) {
		return SessionPack{}, fmt.Errorf("%w: 会话包文件与清单数量不符", ErrInvalid)
	}
	for _, name := range list {
		if !allowed[name] {
			return SessionPack{}, fmt.Errorf("%w: 会话包里包含不认识的文件：%s", ErrInvalid, name)
		}
		delete(allowed, name)
	}
	ctx := context.Background()
	owner, err := s.runningWorkspace(ctx, sb)
	if err != nil {
		return SessionPack{}, err
	}
	remote := "/tmp/lee-sandbox-import-" + randomHex(4) + ".tar.gz"
	if err := uploadToGuestFn(sb.DistroName(), clean, remote); err != nil {
		return SessionPack{}, err
	}
	if err := s.confirmRunningWorkspace(ctx, sb, owner); err != nil {
		return SessionPack{}, err
	}
	out, err := s.runtime.Script(sb, "printf '%s  %s\\n' "+shQuote(sum)+" "+shQuote(remote)+" | sha256sum -c - >/dev/null || exit 1\n"+importScript(remote, onlyShell))
	if err != nil {
		return SessionPack{}, fmt.Errorf("sbx: 导入会话失败：%v：%s", err, strings.TrimSpace(out))
	}
	pack.Imported, pack.Conflicted, pack.Failed = 0, 0, 0
	pack.Results = nil
	pending := map[string]bool{}
	for _, e := range pack.Entries {
		if only == nil || only[e.SessionID] {
			pending[e.SessionID] = true
		}
	}
	newIDs := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		trim := strings.TrimSpace(line)
		// New structured per-file receipt: RESULT <session_id> <status>.
		if fields := strings.Fields(trim); len(fields) == 3 && fields[0] == "RESULT" {
			item := SessionImportItem{SessionID: fields[1], Status: fields[2]}
			if !pending[item.SessionID] || (item.Status != "imported" && item.Status != "conflict" && item.Status != "failed") {
				return pack, fmt.Errorf("导入回执与勾选项不一致")
			}
			delete(pending, item.SessionID)
			pack.Results = append(pack.Results, item)
			switch item.Status {
			case "imported":
				pack.Imported++
				newIDs[item.SessionID] = true
			case "conflict":
				pack.Imported++
				pack.Conflicted++
			case "failed":
				pack.Failed++
			}
			continue
		}
		// Backward-compat with older guest scripts that only print a token.
	}
	for sid := range pending {
		pack.Results = append(pack.Results, SessionImportItem{SessionID: sid, Status: "failed"})
		pack.Failed++
	}
	if len(newIDs) > 0 {
		if err := s.RestorePackMetadata(sb.ID, pack.Entries, newIDs); err != nil {
			return pack, fmt.Errorf("会话已写入，但元数据恢复失败: %w", err)
		}
	}
	return pack, nil
}

// importScript 把会话包解到临时目录，再逐个移进 Claude Code 的项目目录。
// 计数与状态在 mv 成功之后才输出（RESULT <id> <status>），避免移动失败仍被
// 计为成功；冲突文件使用带序号的唯一名，绝不覆盖既有 jsonl。移动失败的
// 文件被隔离到 failed 目录并上报 failed，由宿主生成逐项回执。
func importScript(remote, onlyIDs string) string {
	ts := time.Now().UTC().Format("20060102150405")
	return fmt.Sprintf(`set -u
root=%s
tmp="$root/.import-%s"
faildir="$root/.import-failed-%s"
ONLY_IDS=%q
mkdir -p "$tmp" || { echo "RESULT __all__ failed"; exit 1; }
tar -xzf %s -C "$tmp" || { rm -rf "$tmp"; echo "RESULT __all__ failed"; exit 1; }
cd "$tmp" || { echo "RESULT __all__ failed"; exit 1; }
find . -type f -name '*.jsonl' | while IFS= read -r f; do
  id=$(basename "$f" .jsonl)
  if [ -n "$ONLY_IDS" ]; then
    case " $ONLY_IDS " in *" $id "*) ;; *) continue;; esac
  fi
  dest="$root/${f#./}"
  if ! mkdir -p "$(dirname "$dest")"; then echo "RESULT "$id" failed"; continue; fi
  status="imported"
  if [ -e "$dest" ]; then
    base="${dest%%.jsonl}"
    n=1
    while [ -e "${base}-imported-%s-$n.jsonl" ]; do n=$((n+1)); done
    dest="${base}-imported-%s-$n.jsonl"
    status="conflict"
  fi
  parent=$(dirname "$dest")
  if [ "$(realpath -e "$parent")" != "$parent" ]; then echo "RESULT $id failed"; continue; fi
  if ln -T -- "$f" "$dest"; then
    echo "RESULT $id $status"
  else
    mkdir -p "$faildir" 2>/dev/null || true
    mv -f "$f" "$faildir/" 2>/dev/null || true
    echo "RESULT "$id" failed"
  fi
done
cd /
rm -rf "$tmp" %s
`, guestClaudeProjects, randomHex(4), ts, onlyIDs, remote, ts, ts, remote)
}

// tarListFn is the guest tar listing boundary. Tests replace it without
// starting WSL; production uses the real wsl2 implementation.
var tarListFn = tarListDefault

// tarList 列出包里的文件名。
func tarListDefault(_ *Sandbox, packPath string) ([]string, error) {
	return verifiedPackNames(packPath)
}

// uploadToGuestFn is the guest upload boundary used by import tests.
var uploadToGuestFn = uploadToGuestDefault

// uploadToGuest 把会话包放进沙箱的临时目录。
func uploadToGuestDefault(distro, localPath, remotePath string) error {
	cmd, err := wsl2.NewCommand(wsl2.Exec(distro, "bash", "-c", "cat > "+remotePath)...)
	if err != nil {
		return err
	}
	file, err := os.Open(localPath)
	if err != nil {
		return err
	}
	defer file.Close()
	cmd.Stdin = file
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("sbx: 上传会话包失败：%v：%s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func packPaths(entries []SessionPackEntry) []string {
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, "./"+e.Project+"/"+e.SessionID+".jsonl")
	}
	return out
}

// fileDigest 返回文件大小和 sha256。
func fileDigest(path string) (int64, string, error) {
	file, err := os.Open(path)
	if err != nil {
		return 0, "", err
	}
	defer file.Close()
	sum := sha256.New()
	size, err := io.Copy(sum, file)
	if err != nil {
		return 0, "", err
	}
	return size, hex.EncodeToString(sum.Sum(nil)), nil
}

func manifestPath(dir, packFileName string) string {
	return filepath.Join(dir, strings.TrimSuffix(packFileName, ".tar.gz")+".json")
}

func writePackManifest(dir string, pack SessionPack) error {
	data, err := json.MarshalIndent(pack, "", " ")
	if err != nil {
		return err
	}
	return os.WriteFile(manifestPath(dir, filepath.Base(pack.Path)), append(data, '\n'), 0o600)
}

// readPackManifest 读会话包的清单；没有清单就当它不是会话包。
func readPackManifest(dir, packFileName string) (SessionPack, error) {
	var pack SessionPack
	data, err := os.ReadFile(manifestPath(dir, packFileName))
	if err != nil {
		return pack, fmt.Errorf("%w: 无法读取这个会话包", ErrInvalid)
	}
	if err := json.Unmarshal(data, &pack); err != nil || len(pack.Entries) == 0 {
		return pack, fmt.Errorf("%w: 会话包清单无效", ErrInvalid)
	}
	return pack, nil
}

// ListSessionPacks 列出工作台里已有的会话包。
func (s *Service) ListSessionPacks() ([]SessionPack, error) {
	dir := s.Paths.SessionPacksDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return []SessionPack{}, nil
		}
		return nil, err
	}
	out := []SessionPack{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		var pack SessionPack
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil || json.Unmarshal(data, &pack) != nil {
			continue
		}
		pack.Path = filepath.Join(dir, pack.ID+".tar.gz")
		if url, err := s.GeneratedDownloadURL(pack.Path); err == nil {
			pack.DownloadURL = url
		}
		out = append(out, pack)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt > out[j].CreatedAt })
	return out, nil
}
