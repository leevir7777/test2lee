package sbx

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// sessionMeta stores per-session UI metadata (custom title, archive flag).
type sessionMeta struct {
	Title    string `json:"title,omitempty"`
	Archived bool   `json:"archived,omitempty"`
}

func sessionMetaKey(sandboxID string) string { return "session_meta:" + sandboxID }

func (s *Service) loadSessionMeta(sandboxID string) map[string]sessionMeta {
	out := map[string]sessionMeta{}
	if raw, err := s.Store.Setting(sessionMetaKey(sandboxID)); err == nil && raw != "" {
		_ = json.Unmarshal([]byte(raw), &out)
	}
	return out
}

func (s *Service) saveSessionMeta(sandboxID string, m map[string]sessionMeta) error {
	b, _ := json.Marshal(m)
	return s.Store.SetSetting(sessionMetaKey(sandboxID), string(b))
}

// applySessionMeta overlays custom titles/archive flags and filters archived
// sessions unless includeArchived is true.
func (s *Service) applySessionMeta(sb *Sandbox, sessions []SessionInfo, includeArchived bool) []SessionInfo {
	meta := s.loadSessionMeta(sb.ID)
	out := make([]SessionInfo, 0, len(sessions))
	for _, item := range sessions {
		if m, ok := meta[item.ID]; ok {
			if m.Title != "" {
				item.Title = m.Title
			}
			item.Archived = m.Archived
		}
		if item.Archived && !includeArchived {
			continue
		}
		out = append(out, item)
	}
	return out
}

// RenameSession sets a custom title for a session.
func (s *Service) RenameSession(id, sessionID, title string) error {
	sb, err := s.get(id)
	if err != nil {
		return err
	}
	if !sessionIDRe.MatchString(sessionID) {
		return fmt.Errorf("%w: 会话 ID 无效", ErrInvalid)
	}
	title = strings.TrimSpace(title)
	if len([]rune(title)) > 120 {
		return fmt.Errorf("%w: 会话标题过长（最多 120 字）", ErrInvalid)
	}
	meta := s.loadSessionMeta(sb.ID)
	m := meta[sessionID]
	m.Title = title
	meta[sessionID] = m
	return s.saveSessionMeta(sb.ID, meta)
}

// ArchiveSession hides or restores a session from the default list.
func (s *Service) ArchiveSession(id, sessionID string, archived bool) error {
	sb, err := s.get(id)
	if err != nil {
		return err
	}
	if !sessionIDRe.MatchString(sessionID) {
		return fmt.Errorf("%w: 会话 ID 无效", ErrInvalid)
	}
	meta := s.loadSessionMeta(sb.ID)
	m := meta[sessionID]
	m.Archived = archived
	meta[sessionID] = m
	return s.saveSessionMeta(sb.ID, meta)
}

// DeleteSession backs up the session JSONL to the roaming backup store and
// then removes it from the guest. Requires the sandbox to be running so the
// backup is real; if the backup fails the file is not deleted.
func (s *Service) DeleteSession(ctx context.Context, id, sessionID string) (string, error) {
	sb, err := s.get(id)
	if err != nil {
		return "", err
	}
	if !sessionIDRe.MatchString(sessionID) {
		return "", fmt.Errorf("%w: 会话 ID 无效", ErrInvalid)
	}
	unlock, err := s.acquireSandboxOpLock(sb.ID, "delete-session", "")
	if err != nil {
		return "", err
	}
	defer unlock()
	report, err := s.sessions(ctx, sb.ID, true)
	if err != nil {
		return "", err
	}
	if !report.Running {
		return "", fmt.Errorf("%w: 沙箱未运行，无法备份并删除会话", ErrInvalid)
	}
	guestPath := ""
	for _, item := range report.Sessions {
		if item.ID == sessionID {
			guestPath = item.Path
			break
		}
	}
	if guestPath == "" {
		return "", ErrNotFound
	}
	clean := "/" + strings.TrimPrefix(strings.ReplaceAll(guestPath, "..", ""), "/")
	if !strings.HasPrefix(clean, "/workspace/.claude/projects/") || strings.ContainsAny(clean, "\r\n\x00") {
		return "", fmt.Errorf("%w: 会话路径异常，拒绝删除", ErrInvalid)
	}
	backupDir := s.Paths.BackupsDir(sb.ID)
	idPart := "session-" + sessionID + "-" + nowCompact()
	hostBackup := backupDir + `/` + idPart + ".jsonl"
	wslBackup, werr := wslPath(hostBackup)
	if werr != nil {
		return "", werr
	}
	script := "set -e\nmkdir -p " + shQuote(mustWSLDir(backupDir)) + "\ncp -- " + shQuote(clean) + " " + shQuote(wslBackup) + "\ntest -s " + shQuote(wslBackup) + "\nrm -f -- " + shQuote(clean) + "\n"
	if err := s.confirmRunningWorkspace(ctx, sb, report.owner); err != nil {
		return "", err
	}
	if out, err := s.runtime.RootExec(sb, script); err != nil {
		return "", fmt.Errorf("删除会话失败：%s", strings.TrimSpace(out+" "+err.Error()))
	}
	meta := s.loadSessionMeta(sb.ID)
	delete(meta, sessionID)
	_ = s.saveSessionMeta(sb.ID, meta)
	op := s.BeginOp("session-delete", sb.ID, "删除会话 "+sessionID)
	s.FinishOp(op, nil, "已备份到 "+hostBackup)
	return hostBackup, nil
}

func nowCompact() string {
	return strings.NewReplacer("-", "", ":", "", "T", "", "Z", "", ".", "").Replace(now())
}

func mustWSLDir(hostDir string) string {
	if p, err := wslPath(hostDir); err == nil {
		return p
	}
	return hostDir
}

// TranscriptMessage is one parsed line of a Claude Code session JSONL.
type TranscriptMessage struct {
	Role      string `json:"role"`
	Text      string `json:"text"`
	Timestamp string `json:"timestamp,omitempty"`
	Kind      string `json:"kind,omitempty"` // text | tool_use | tool_result | summary
	Tool      string `json:"tool,omitempty"`
}

// SessionTranscript is the viewable content of one session.
type SessionTranscript struct {
	SandboxID string              `json:"sandbox_id"`
	SessionID string              `json:"session_id"`
	Title     string              `json:"title,omitempty"`
	Cwd       string              `json:"cwd,omitempty"`
	Messages  []TranscriptMessage `json:"messages"`
	Truncated bool                `json:"truncated"`
	Offline   bool                `json:"offline"`
	CachedAt  string              `json:"cached_at,omitempty"`
	Query     string              `json:"query,omitempty"`
}

type transcriptCache struct {
	Transcript SessionTranscript `json:"transcript"`
	SavedAt    string            `json:"saved_at"`
}

func transcriptCacheKey(sbID, sid string) string { return "session_cache:" + sbID + ":" + sid }

var cwdFieldRe = regexp.MustCompile(`"cwd"\s*:\s*"([^"]+)"`)

// ViewSession reads and parses a session transcript. When the sandbox is
// stopped the last cached copy is returned with Offline=true.
func (s *Service) ViewSession(ctx context.Context, id, sessionID, query string) (SessionTranscript, error) {
	sb, err := s.get(id)
	if err != nil {
		return SessionTranscript{}, err
	}
	if !sessionIDRe.MatchString(sessionID) {
		return SessionTranscript{}, fmt.Errorf("%w: 会话 ID 无效", ErrInvalid)
	}
	report, err := s.sessions(ctx, sb.ID, true)
	if err != nil {
		return SessionTranscript{}, err
	}
	if !report.Running {
		raw, _ := s.Store.Setting(transcriptCacheKey(sb.ID, sessionID))
		if raw == "" {
			return SessionTranscript{}, fmt.Errorf("%w: 沙箱未运行且没有该会话的本地缓存，启动沙箱后再查看", ErrNotFound)
		}
		var c transcriptCache
		if err := json.Unmarshal([]byte(raw), &c); err != nil {
			return SessionTranscript{}, err
		}
		c.Transcript.Offline = true
		c.Transcript.CachedAt = c.SavedAt
		return filterTranscript(c.Transcript, query), nil
	}
	var found *SessionInfo
	for i := range report.Sessions {
		if report.Sessions[i].ID == sessionID {
			found = &report.Sessions[i]
			break
		}
	}
	if found == nil {
		return SessionTranscript{}, ErrNotFound
	}
	clean := "/" + strings.TrimPrefix(strings.ReplaceAll(found.Path, "..", ""), "/")
	if !strings.HasPrefix(clean, "/workspace/.claude/projects/") {
		return SessionTranscript{}, fmt.Errorf("%w: 会话路径异常", ErrInvalid)
	}
	if err := s.confirmRunningWorkspace(ctx, sb, report.owner); err != nil {
		return SessionTranscript{}, err
	}
	out, err := s.runtime.RootExecContext(ctx, sb, "tail -c 786432 -- "+shQuote(clean)+" 2>/dev/null")
	if err != nil {
		return SessionTranscript{}, fmt.Errorf("读取会话内容失败：%w", err)
	}
	if err := s.confirmWorkspace(ctx, sb, report.owner); err != nil {
		return SessionTranscript{}, err
	}
	tr := parseTranscript(out)
	tr.SandboxID, tr.SessionID, tr.Title = sb.ID, sessionID, found.Title
	if m := cwdFieldRe.FindStringSubmatch(out); len(m) == 2 {
		if validateGuestCwd(m[1]) == nil {
			tr.Cwd = m[1]
		}
	}
	if tr.Cwd == "" {
		tr.Cwd = ClaudeWorkDir
	}
	tr.Truncated = len(out) >= 786432
	if b, err := json.Marshal(transcriptCache{Transcript: tr, SavedAt: now()}); err == nil {
		_ = s.Store.SetSetting(transcriptCacheKey(sb.ID, sessionID), string(b))
	}
	return filterTranscript(tr, query), nil
}

func filterTranscript(tr SessionTranscript, query string) SessionTranscript {
	q := strings.ToLower(strings.TrimSpace(query))
	tr.Query = q
	if q == "" {
		return tr
	}
	out := make([]TranscriptMessage, 0, len(tr.Messages))
	for _, m := range tr.Messages {
		if strings.Contains(strings.ToLower(m.Text), q) || strings.Contains(strings.ToLower(m.Role), q) || strings.Contains(strings.ToLower(m.Tool), q) {
			out = append(out, m)
		}
	}
	tr.Messages = out
	return tr
}

func parseTranscript(raw string) SessionTranscript {
	tr := SessionTranscript{Messages: []TranscriptMessage{}}
	lines := strings.Split(raw, "\n")
	max := len(lines)
	if max > 400 {
		tr.Truncated = true
		lines = lines[len(lines)-400:]
	}
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var rec map[string]any
		if json.Unmarshal([]byte(line), &rec) != nil {
			continue
		}
		typ, _ := rec["type"].(string)
		ts, _ := rec["timestamp"].(string)
		if typ == "summary" {
			if s, _ := rec["summary"].(string); s != "" {
				tr.Messages = append(tr.Messages, TranscriptMessage{Role: "system", Kind: "summary", Text: s, Timestamp: ts})
			}
			continue
		}
		msg, _ := rec["message"].(map[string]any)
		if msg == nil {
			continue
		}
		role, _ := msg["role"].(string)
		if role == "" {
			role = typ
		}
		switch content := msg["content"].(type) {
		case string:
			if strings.TrimSpace(content) != "" {
				tr.Messages = append(tr.Messages, TranscriptMessage{Role: role, Kind: "text", Text: content, Timestamp: ts})
			}
		case []any:
			for _, blockAny := range content {
				block, _ := blockAny.(map[string]any)
				if block == nil {
					continue
				}
				btype, _ := block["type"].(string)
				switch btype {
				case "text":
					if t, _ := block["text"].(string); strings.TrimSpace(t) != "" {
						tr.Messages = append(tr.Messages, TranscriptMessage{Role: role, Kind: "text", Text: t, Timestamp: ts})
					}
				case "tool_use":
					name, _ := block["name"].(string)
					input, _ := json.Marshal(block["input"])
					text := "[调用工具 " + name + "]"
					if len(input) > 0 && string(input) != "null" {
						text += " " + truncateRunes(string(input), 600)
					}
					tr.Messages = append(tr.Messages, TranscriptMessage{Role: role, Kind: "tool_use", Tool: name, Text: text, Timestamp: ts})
				case "tool_result":
					text := "[工具结果]"
					switch c := block["content"].(type) {
					case string:
						text += " " + truncateRunes(c, 600)
					case []any:
						parts := []string{}
						for _, p := range c {
							if pm, ok := p.(map[string]any); ok {
								if t, ok := pm["text"].(string); ok {
									parts = append(parts, t)
								}
							}
						}
						if len(parts) > 0 {
							text += " " + truncateRunes(strings.Join(parts, "\n"), 600)
						}
					}
					tr.Messages = append(tr.Messages, TranscriptMessage{Role: "tool", Kind: "tool_result", Text: text, Timestamp: ts})
				case "thinking":
					// Keep thinking collapsed out of the transcript view.
				}
			}
		}
	}
	if len(tr.Messages) > 300 {
		tr.Messages = tr.Messages[len(tr.Messages)-300:]
		tr.Truncated = true
	}
	return tr
}

// SearchSessions matches a text query against titles, IDs, projects and
// (when running) session file contents. Archived sessions are excluded unless
// includeArchived is true, matching the list and group counts.
func (s *Service) SearchSessions(id, query string, includeArchived bool) (SessionsReport, error) {
	report, err := s.Sessions(id, includeArchived)
	if err != nil {
		return report, err
	}
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return report, nil
	}
	contentHits := map[string]bool{}
	if report.Running {
		sb, err := s.Store.GetSandbox(report.SandboxID)
		if err != nil {
			return SessionsReport{}, err
		}
		if err := s.confirmRunningWorkspace(context.Background(), sb, report.owner); err != nil {
			return SessionsReport{}, err
		}
		if out, err := s.runtime.RootExec(sb, "grep -rlF -- "+shQuote(query)+" /workspace/.claude/projects 2>/dev/null | head -n 120"); err == nil {
			if err := s.confirmWorkspace(context.Background(), sb, report.owner); err != nil {
				return SessionsReport{}, err
			}
			for _, line := range strings.Split(out, "\n") {
				base := line[strings.LastIndex(line, "/")+1:]
				if strings.HasSuffix(base, ".jsonl") {
					contentHits[strings.TrimSuffix(base, ".jsonl")] = true
				}
			}
		}
	}
	matched := []SessionInfo{}
	for _, item := range report.Sessions {
		hay := strings.ToLower(item.Title + " " + item.ID + " " + item.Project)
		if strings.Contains(hay, q) || contentHits[item.ID] {
			matched = append(matched, item)
		}
	}
	report.Sessions = matched
	report.Query = query
	return report, nil
}

// ContinueSession resumes a user's own session through the official CLI,
// inside the session's original project directory.
func (s *Service) ContinueSession(ctx context.Context, id, sessionID, prompt, title string) (AITask, error) {
	sb, err := s.get(id)
	if err != nil {
		return AITask{}, err
	}
	if !sessionIDRe.MatchString(sessionID) {
		return AITask{}, fmt.Errorf("%w: 会话 ID 无效", ErrInvalid)
	}
	tr, err := s.ViewSession(ctx, sb.ID, sessionID, "")
	if err != nil {
		return AITask{}, err
	}
	if tr.Offline {
		return AITask{}, fmt.Errorf("%w: 离线会话只能查看，请先启动沙箱", ErrInvalid)
	}
	cwd := strings.TrimSpace(tr.Cwd)
	if cwd == "" {
		return AITask{}, fmt.Errorf("%w: 会话记录缺少工作目录，无法安全继续", ErrInvalid)
	}
	if err := validateGuestCwd(cwd); err != nil {
		return AITask{}, fmt.Errorf("%w: 会话原项目目录无效：%v", ErrInvalid, err)
	}
	// StartTask validates the physical directory under the sandbox operation
	// lock before queueing. A separate unguarded test here can wake WSL.
	return s.StartTask(ctx, sb.ID, StartTaskRequest{Kind: "continue", SessionID: sessionID, Prompt: prompt, Cwd: cwd, Title: title})
}
