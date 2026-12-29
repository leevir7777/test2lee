package sbx

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"unicode"
)

// DialogHandler runs on the desktop host. A nil handler means that the
// desktop is starting or shutting down and must refuse interactive work.
type DialogHandler func(context.Context, Dialog) (DialogResult, error)
type Dialog struct {
	Kind    string `json:"kind"`
	Title   string `json:"title"`
	Text    string `json:"text"`
	Initial string `json:"initial"`
	Action  string `json:"-"`
	English bool   `json:"-"`
}
type DialogResult struct {
	Accepted bool   `json:"accepted"`
	Value    string `json:"value"`
}

func (s *Server) SetDialogHandler(h DialogHandler) {
	s.dialogHost.Store(&h)
	if desktop, ok := s.backend.(*Service); ok && s.desktop != nil {
		if h != nil {
			desktop.mcpSessions.desk.Store(s)
		} else {
			desktop.mcpSessions.desk.CompareAndSwap(s, nil)
			desktop.closeMCP("")
		}
	}
}

func (s *Server) dialogEnglish() bool {
	p, ok := s.backend.(interface{ Prefs() Prefs })
	return ok && p.Prefs().Language == "en-US"
}

var errNoDialog = errors.New("native dialog unavailable")

func (s *Server) askDialog(ctx context.Context, d Dialog) (DialogResult, error) {
	host := s.dialogHost.Load()
	if host == nil || *host == nil || ctx.Err() != nil || s.workbenchExiting.Load() || !s.dialogBusy.CompareAndSwap(false, true) {
		return DialogResult{}, errNoDialog
	}
	defer s.dialogBusy.Store(false)
	answer, err := (*host)(ctx, d)
	if err != nil || host != s.dialogHost.Load() || ctx.Err() != nil || s.workbenchExiting.Load() {
		return DialogResult{}, errNoDialog
	}
	if !answer.Accepted || (d.Kind != "input" && d.Kind != "secret") {
		answer.Value = ""
	}
	return answer, nil
}

func (s *Server) dialogFailure(w http.ResponseWriter, en bool) {
	msg := "无法打开桌面对话框，操作已取消。"
	if en {
		msg = "Cannot open the desktop dialog. Action cancelled."
	}
	writeError(w, http.StatusServiceUnavailable, msg)
}

func (s *Server) desktopDialog(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	r.Body = http.MaxBytesReader(w, r.Body, 128<<10)
	var d Dialog
	if !decode(w, r, &d) {
		return
	}
	if !slices.Contains([]string{"input", "secret", "confirm", "notice"}, d.Kind) ||
		len(d.Title) > 256 || len(d.Text) > 30000 || len(d.Initial) > 30000 ||
		strings.ContainsRune(d.Title+d.Text+d.Initial, 0) || d.Kind != "input" && d.Initial != "" {
		writeError(w, http.StatusBadRequest, "Invalid dialog")
		return
	}
	d.English = s.dialogEnglish()
	d.Title = dialogLabel(d.Title)
	d.Text = redactCredentials(d.Text)
	answer, err := s.askDialog(r.Context(), d)
	if err != nil {
		s.dialogFailure(w, d.English)
		return
	}
	writeJSON(w, http.StatusOK, answer)
}

func dialogLabel(label string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return ' '
		}
		return r
	}, redactCredentials(label))
}

type dialogTarget struct{ id, name, created string }

func (s *Server) dialogTargets(ids []string) []dialogTarget {
	list, err := s.backend.List()
	if err != nil || len(ids) == 0 || len(ids) > len(list) {
		return nil
	}
	byID := make(map[string]*Sandbox, len(list))
	for _, sb := range list {
		byID[sb.ID] = sb
	}
	out := make([]dialogTarget, 0, len(ids))
	for _, id := range ids {
		sb := byID[id]
		if sb == nil || id == "" {
			return nil
		}
		delete(byID, id)
		out = append(out, dialogTarget{id, sb.Name, sb.CreatedAt})
	}
	return out
}

// The same request that obtained consent performs the operation. The page
// cannot supply a title, reuse a grant, or change the target list afterwards.
func (s *Server) confirmSandboxes(w http.ResponseWriter, r *http.Request, ids []string, action string, opts DeleteOptions) bool {
	// Preserve non-interactive API clients of the standalone CLI server. The
	// bundled UI always requires a host and never falls through to that API.
	if s.desktop == nil && s.dialogHost.Load() == nil && r.Header.Get("X-Lee-Dialog") == "" {
		return true
	}
	en := s.dialogEnglish()
	choose := func(zh, us string) string {
		if en {
			return us
		}
		return zh
	}
	before := s.dialogTargets(ids)
	if before == nil {
		writeError(w, http.StatusConflict, choose("沙箱列表已变化，请刷新。", "Sandbox list changed. Refresh and try again."))
		return false
	}
	var names strings.Builder
	for _, t := range before {
		fmt.Fprintf(&names, "\n•  %s  [%s]", dialogLabel(t.name), dialogLabel(t.id))
		if names.Len() > 30000 {
			writeError(w, http.StatusBadRequest, choose("请减少选择的沙箱数量。", "Select fewer sandboxes."))
			return false
		}
	}
	d := Dialog{Kind: "confirm", English: en, Action: choose("删除", "Delete"), Title: choose("删除沙箱", "Delete sandbox")}
	if len(ids) > 1 {
		d.Title = fmt.Sprintf(choose("批量删除 %d 个沙箱", "Delete %d sandboxes"), len(ids))
	}
	d.Text = choose("先备份工作区，再删除运行环境、浏览器资料和沙箱记录。保留持久化数据和全局备份。", "The workspace will be backed up before removing the runtime, browser profile and sandbox record. Persistent data and global backups will be kept.")
	if opts.BackupFirst && !opts.KeepPersistent {
		d.Text = choose("先备份工作区，再删除运行环境、浏览器资料、持久化数据和沙箱记录。保留全局备份。", "The workspace will be backed up first. The runtime, browser profile, persistent data and sandbox record will be removed. Global backups will be kept.")
	}
	if action == "stop" {
		d.Title = fmt.Sprintf(choose("停止 %d 个沙箱", "Stop selected sandboxes (%d)"), len(ids))
		d.Text = choose("请先保存工作。将关闭所选沙箱的浏览器、Claude Desktop 和终端，再停止 WSL。运行中的任务可能中断。文件将保留。", "Save your work first. The selected sandboxes’ browsers, Claude Desktop clients and terminals will close, then WSL will stop for those sandboxes. Running tasks may be interrupted. Files will be kept.")
		d.Action = choose("停止", "Stop")
	}
	if opts.Permanent {
		d.Title = choose("彻底删除沙箱", "Permanent sandbox deletion")
		d.Text = choose("不备份工作区。运行环境、浏览器资料、持久化数据和沙箱记录将被永久删除。只保留已有的全局备份。", "No new backup will be made. The workspace, runtime, browser profile, persistent data and sandbox record will be permanently deleted. Only existing global backups will remain.")
		d.Action = choose("继续", "Continue")
	}
	for round := 0; ; round++ {
		d.Text += "\n" + names.String()
		result, err := s.askDialog(r.Context(), d)
		if err != nil {
			s.dialogFailure(w, en)
			return false
		}
		if !result.Accepted {
			writeJSON(w, http.StatusConflict, map[string]any{"cancelled": true, "error": choose("已取消", "Cancelled")})
			return false
		}
		if !opts.Permanent || round > 0 {
			break
		}
		d.Title = choose("确认永久删除", "Confirm permanent deletion")
		d.Text = choose("此操作无法撤销。确定不创建新备份并永久删除以下沙箱及其持久化数据？", "This cannot be undone. Permanently delete this sandbox and its persistent data without making a new backup?")
		d.Action = choose("永久删除", "Delete permanently")
	}
	if !slices.Equal(before, s.dialogTargets(ids)) || r.Context().Err() != nil || s.workbenchExiting.Load() {
		writeError(w, http.StatusConflict, choose("沙箱状态已改变，操作已取消。", "Sandbox changed. Action cancelled."))
		return false
	}
	return true
}
