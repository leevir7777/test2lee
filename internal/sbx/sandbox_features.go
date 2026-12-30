package sbx

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
)

const sandboxFeaturesPrefix = "sandbox.features."
const macDesktopIsolationMessage = "当前系统无法同时启用桌面版防护和沙箱网络隔离，已阻止启动。"
const macIsolationRetry = "隔离检测未完成，已阻止启动。请重新检测。"

// Validate only new selections. A capability change must not remove a
// previously saved choice, prevent shutdown or stop other tools being added.
func checkNewDesktopSelection(requested, existing []string, available func() bool) error {
	if slices.Contains(requested, "desktop") && !slices.Contains(existing, "desktop") && !available() {
		return fmt.Errorf("%w: %s", ErrInvalid, macDesktopIsolationMessage)
	}
	return nil
}

type sandboxFeaturesKey struct{}

var featureNames = []string{"terminal", "browser", "desktop"}

// Absent selections belong to earlier clients. Explicit choices must contain
// at least one supported tool. Store a canonical order, even across additions.
func normalizeFeatures(in []string) ([]string, error) {
	out := make([]string, 0, len(featureNames))
	for _, feature := range featureNames {
		if slices.Contains(in, feature) {
			out = append(out, feature)
		}
	}
	if len(out) == 0 || len(out) != len(in) {
		return nil, fmt.Errorf("%w: 请至少选择一项功能，且不能重复", ErrInvalid)
	}
	return out, nil
}

func (s *Service) sandboxFeatures(id string) ([]string, error) {
	raw, err := s.Store.Setting(sandboxFeaturesPrefix + id)
	if err != nil {
		return nil, err
	}
	if raw == "" {
		return slices.Clone(featureNames), nil
	}
	var fs []string
	if err := json.Unmarshal([]byte(raw), &fs); err != nil {
		return nil, fmt.Errorf("沙箱功能设置损坏")
	}
	return normalizeFeatures(fs)
}

func (s *Service) addSandboxFeatures(id string, requested []string) ([]string, error) {
	fs, _, err := s.updateSandboxFeatures(context.Background(), id, requested, false)
	return fs, err
}

func featureChange(mode string, old, requested []string, browserOnly, mac bool) ([]string, string, error) {
	if mode == ModeWebOnly && (!mac || !slices.Equal(old, []string{"browser"})) {
		return nil, "", fmt.Errorf("%w: 仅浏览器模式的功能记录异常", ErrInvalid)
	}
	if browserOnly {
		if !mac || mode != ModeSandbox && mode != ModeWebOnly || len(requested) != 0 && !slices.Equal(requested, []string{"browser"}) {
			return nil, "", fmt.Errorf("%w: 仅浏览器模式无法启用其他工具", ErrInvalid)
		}
		return []string{"browser"}, ModeWebOnly, nil
	}
	extra, err := normalizeFeatures(requested)
	if err != nil {
		return nil, "", err
	}
	next := make([]string, 0, len(featureNames))
	for _, f := range featureNames {
		if slices.Contains(old, f) || slices.Contains(extra, f) {
			next = append(next, f)
		}
	}
	if mode == ModeWebOnly && len(next) > 1 {
		mode = ModeSandbox
	}
	return next, mode, nil
}

func (s *Service) updateSandboxFeatures(ctx context.Context, id string, requested []string, browserOnly bool) ([]string, string, error) {
	sb, unlock, err := s.lockNetworkEdit(id, "add-features")
	if err != nil {
		return nil, "", err
	}
	defer unlock()
	old, err := s.sandboxFeatures(sb.ID)
	if err != nil {
		return nil, "", err
	}
	next, mode, err := featureChange(sb.Mode, old, requested, browserOnly, usesLima)
	if err != nil {
		return nil, "", err
	}
	available := macDesktopIsolationAvailable
	if limaARMGuest && slices.Contains(next, "desktop") && !slices.Contains(old, "desktop") {
		choice, e := s.desktopMode(sb)
		if e != nil {
			return nil, "", e
		}
		if choice == desktopModeOfficialProxy {
			available = func() bool { return true }
		}
	}
	if err = checkNewDesktopSelection(next, old, available); err != nil {
		return nil, "", err
	}
	if mode != sb.Mode {
		if err := s.checkBrowserModeSwitch(ctx, sb); err != nil {
			return nil, "", err
		}
		if limaARMGuest && mode == ModeWebOnly {
			if err := saveDesktopMode(s.Paths, sb, desktopModeStrict); err != nil {
				return nil, "", err
			}
		}
		return next, mode, s.Store.changeSandboxMode(ctx, sb, mode, next)
	}
	if slices.Equal(next, old) {
		return old, mode, nil
	}
	return next, mode, s.Store.SetSetting(sandboxFeaturesPrefix+sb.ID, jsonText(next))
}

// Preserve credentials, configuration, mounts and the original VM lease.
// A stale status or failed features write rolls back the mode as well.
func (s *Store) changeSandboxMode(ctx context.Context, sb *Sandbox, mode string, features []string) error {
	if err := s.beginStateWrite(); err != nil {
		return err
	}
	defer s.endStateWrite()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, "UPDATE sandboxes SET mode=?, updated_at=? WHERE id=? AND created_at=? AND mode=? AND status=?",
		mode, now(), sb.ID, sb.CreatedAt, sb.Mode, StatusStopped)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return fmt.Errorf("%w: 沙箱状态已变化，请停止后重试", ErrInvalid)
	}
	if err := setEditJSON(tx, sandboxFeaturesPrefix+sb.ID, features); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Server) addSandboxFeatures(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Features    []string `json:"features"`
		BrowserOnly bool     `json:"browser_only"`
	}
	if !decode(w, r, &req) {
		return
	}
	svc, ok := s.backend.(*Service)
	if !ok {
		writeError(w, http.StatusNotImplemented, "此环境不支持添加功能")
		return
	}
	fs, mode, err := svc.updateSandboxFeatures(r.Context(), r.PathValue("id"), req.Features, req.BrowserOnly)
	if err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"features": fs, "mode": mode, "web_only": mode == ModeWebOnly})
}

func (s *Server) browserOnStart(id string) (bool, error) {
	svc, ok := s.backend.(*Service)
	if !ok {
		return true, nil
	}
	fs, err := svc.sandboxFeatures(id)
	return slices.Contains(fs, "browser"), err
}

func withCreationFeatures(ctx context.Context, features []string) context.Context {
	return context.WithValue(ctx, sandboxFeaturesKey{}, features)
}
