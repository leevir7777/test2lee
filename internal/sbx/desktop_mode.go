package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
)

const (
	desktopModeStrict        = "strict"
	desktopModeOfficialProxy = "official_proxy"
)

var errDesktopConsent = errors.New("无法核实此沙箱的桌面版授权，请重新选择模式")

// Local runtime state is not part of a sandbox's settings, template, clone
// or workspace backup. Deleting the runtime also removes this approval.
type desktopConsent struct {
	ID      string `json:"sandbox_id"`
	Created string `json:"created_at"`
	Mode    string `json:"mode"`
}

func desktopConsentPath(p Paths, sb *Sandbox) (string, error) {
	if sb == nil || !loginIdentifier.MatchString(sb.ID) || sb.CreatedAt == "" || !filepath.IsAbs(p.Local) {
		return "", errDesktopConsent
	}
	dir := p.RuntimeDir(sb.ID)
	for _, d := range []string{p.Local, p.RuntimesDir(), dir} {
		if info, err := os.Lstat(d); !os.IsNotExist(err) && (err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0) {
			return "", errDesktopConsent
		}
	}
	return filepath.Join(dir, "desktop-proxy-consent-v1.json"), nil
}

func readDesktopMode(p Paths, sb *Sandbox) (string, error) {
	path, err := desktopConsentPath(p, sb)
	if err != nil {
		return desktopModeStrict, err
	}
	st, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return desktopModeStrict, nil
	}
	if err != nil || !st.Mode().IsRegular() || st.Size() > 1024 || (limaARMGuest && st.Mode().Perm()&0077 != 0) {
		return desktopModeStrict, errDesktopConsent
	}
	var saved desktopConsent
	raw, err := os.ReadFile(path)
	if err != nil || !mcpExactObject(raw, "sandbox_id created_at mode") || json.Unmarshal(raw, &saved) != nil ||
		saved != (desktopConsent{sb.ID, sb.CreatedAt, desktopModeOfficialProxy}) {
		return desktopModeStrict, errDesktopConsent
	}
	return desktopModeOfficialProxy, nil
}

func (s *Service) desktopMode(sb *Sandbox) (string, error) {
	if !limaARMGuest || sb == nil || sb.webOnly() {
		return desktopModeStrict, nil
	}
	return readDesktopMode(s.Paths, sb)
}

func (s *Service) applyDesktopMode(sb *Sandbox, view *SandboxView) {
	if limaARMGuest && !sb.webOnly() {
		// A local file problem cannot hide the entire sandbox list. The
		// status, install and launch paths still refuse unreadable consent.
		view.DesktopMode, _ = s.desktopMode(sb)
	}
}

// Caller holds the same operation lock as launch and has checked that all
// Desktop sessions for this sandbox have ended.
func saveDesktopMode(p Paths, sb *Sandbox, mode string) error {
	path, err := desktopConsentPath(p, sb)
	if err != nil || sb.Mode != ModeSandbox {
		return errDesktopConsent
	}
	switch mode {
	case desktopModeStrict:
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return errDesktopConsent
		}
	case desktopModeOfficialProxy:
		if err := writeJSONAtomic(path, desktopConsent{sb.ID, sb.CreatedAt, mode}); err != nil {
			return errDesktopConsent
		}
	default:
		return ErrInvalid
	}
	return nil
}

func desktopModeInput(raw []byte) (string, bool) {
	var req struct {
		Mode    string `json:"mode"`
		Confirm bool   `json:"confirm"`
	}
	if len(raw) > 128 || !mcpExactObject(raw, "mode confirm") || json.Unmarshal(raw, &req) != nil || !req.Confirm {
		return "", false
	}
	return req.Mode, req.Mode == desktopModeStrict || req.Mode == desktopModeOfficialProxy
}

func (s *Server) desktopModeAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	svc, ok := s.backend.(*Service)
	if !limaARMGuest || !ok || s.desktop == nil || s.token == "" || svc.Store == nil || svc.launchDisabled ||
		svc.mcpSessions.desk.Load() != s || s.URL() == "" || r.Header.Get("Origin") != s.URL() ||
		r.URL.RawQuery != "" || svc.Store.writeBlocked.Load() {
		writeError(w, http.StatusForbidden, ErrDesktopRequired.Error())
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 129))
	mode, valid := desktopModeInput(raw)
	if err != nil || !valid {
		writeError(w, http.StatusBadRequest, "请确认桌面版模式")
		return
	}
	id := r.PathValue("id")
	sb, err := svc.Store.GetSandbox(id)
	if err != nil || sb.ID != id || sb.Mode != ModeSandbox || !loginIdentifier.MatchString(id) {
		writeError(w, http.StatusBadRequest, "请选择完整沙箱")
		return
	}
	if mode == desktopModeOfficialProxy {
		en := s.dialogEnglish()
		d := Dialog{Kind: "confirm", Title: "启用官方客户端代理？", Action: "确认启用", Text: "「" + dialogLabel(sb.Name) + "」的 Claude Desktop 将使用此沙箱的代理设置。没有系统级限网，辅助进程可能直连。客户端仍可访问本机应用目录和钥匙串。"}
		if en {
			d = Dialog{Kind: "confirm", English: true, Title: "Enable the official client proxy?", Action: "Enable", Text: "Claude Desktop in " + dialogLabel(sb.Name) + " will use this sandbox’s proxy settings. Without OS network restrictions, helpers may connect directly. The client may still use local app folders and the macOS keychain."}
		}
		answer, e := s.askDialog(r.Context(), d)
		if e != nil || !answer.Accepted {
			writeError(w, http.StatusConflict, svc.restartMessage("已取消切换桌面版模式。", "Desktop mode change cancelled."))
			return
		}
	}
	unlock, err := svc.acquireSandboxOpLock(id, "desktop-mode", "")
	if err != nil {
		adminErr(w, err)
		return
	}
	defer unlock()
	cur, err := svc.Store.GetSandbox(id)
	if err != nil || cur.CreatedAt != sb.CreatedAt || cur.Mode != sb.Mode || cur.Name != sb.Name ||
		svc.mcpSessions.desk.Load() != s || r.Context().Err() != nil {
		adminErr(w, ErrLineRevisionConflict)
		return
	}
	if err := svc.guardDesktopDelete(r.Context(), id); err != nil {
		writeError(w, http.StatusConflict, svc.restartMessage("请先完全退出此沙箱的 Claude Desktop，再切换模式。", "Quit Claude Desktop in this sandbox before switching modes."))
		return
	}
	if err := svc.Store.beginStateWrite(); err != nil {
		adminErr(w, err)
		return
	}
	defer svc.Store.endStateWrite()
	if err := saveDesktopMode(svc.Paths, cur, mode); err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"sandbox_id": id, "desktop_mode": mode})
}

// Only a persisted choice on the current sandbox can scope an install or
// status check. A request can supply an ID, never a launch policy.
type desktopScopeKey struct{}

func (s *Server) desktopScope(ctx context.Context, id string) (context.Context, error) {
	svc, ok := s.backend.(*Service)
	if !limaARMGuest || !ok || svc.Store == nil || !loginIdentifier.MatchString(id) {
		return ctx, ErrInvalid
	}
	sb, err := svc.Store.GetSandbox(id)
	if err != nil || sb.ID != id || sb.Mode != ModeSandbox {
		return ctx, ErrInvalid
	}
	mode, err := svc.desktopMode(sb)
	if err != nil {
		return ctx, err
	}
	return context.WithValue(ctx, desktopScopeKey{}, desktopConsent{sb.ID, sb.CreatedAt, mode}), nil
}

func officialDesktopScope(ctx context.Context) bool {
	scope, ok := ctx.Value(desktopScopeKey{}).(desktopConsent)
	return limaARMGuest && ok && scope.ID != "" && scope.Created != "" && scope.Mode == desktopModeOfficialProxy
}

// Package audit and download can outlive a mode change or a sandbox.
// Never return a stale "ready" result to a new generation.
func (s *Server) desktopScopeCurrent(ctx context.Context) bool {
	scope, ok := ctx.Value(desktopScopeKey{}).(desktopConsent)
	if !ok {
		return true
	}
	now, err := s.desktopScope(ctx, scope.ID)
	return err == nil && now.Value(desktopScopeKey{}) == scope
}

func addDesktopScope(ctx context.Context, status map[string]any) {
	if scope, ok := ctx.Value(desktopScopeKey{}).(desktopConsent); ok && status != nil {
		status["sandbox_id"], status["desktop_mode"] = scope.ID, scope.Mode
	}
}

func desktopStatusID(query string) (string, error) {
	if query == "" {
		return "", nil
	}
	values, err := url.ParseQuery(query)
	if err != nil || len(values) != 1 || len(values["sandbox_id"]) != 1 || !loginIdentifier.MatchString(values.Get("sandbox_id")) {
		return "", ErrInvalid
	}
	return values.Get("sandbox_id"), nil
}
