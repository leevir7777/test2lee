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
	extra, err := normalizeFeatures(requested)
	if err != nil {
		return nil, err
	}
	sb, unlock, err := s.lockNetworkEdit(id, "add-features")
	if err != nil {
		return nil, err
	}
	defer unlock()
	old, err := s.sandboxFeatures(sb.ID)
	if err != nil {
		return nil, err
	}
	if err = checkNewDesktopSelection(extra, old, macDesktopIsolationAvailable); err != nil {
		return nil, err
	}
	next := make([]string, 0, len(featureNames))
	for _, f := range featureNames {
		if slices.Contains(old, f) || slices.Contains(extra, f) {
			next = append(next, f)
		}
	}
	if slices.Equal(next, old) {
		return old, nil
	}
	return next, s.Store.SetSetting(sandboxFeaturesPrefix+sb.ID, jsonText(next))
}

func (s *Server) addSandboxFeatures(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Features []string `json:"features"`
	}
	if !decode(w, r, &req) {
		return
	}
	svc, ok := s.backend.(*Service)
	if !ok {
		writeError(w, http.StatusNotImplemented, "此环境不支持添加功能")
		return
	}
	fs, err := svc.addSandboxFeatures(r.PathValue("id"), req.Features)
	if err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"features": fs})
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
