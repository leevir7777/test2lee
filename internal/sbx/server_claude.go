package sbx

// server_claude.go serves the Claude settings endpoints and the live exit-IP
// endpoints used by the workbench's status bar.

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
)

func writeClaudeView(w http.ResponseWriter, view ClaudeView) {
	writeJSON(w, http.StatusOK, view)
}

func (s *Server) getClaudeSettings(w http.ResponseWriter, r *http.Request) {
	f, ok := s.features(w)
	if !ok {
		return
	}
	view, err := f.ClaudeSettingsView(r.PathValue("id"))
	if err != nil {
		status, msg := classify(err)
		writeError(w, status, msg)
		return
	}
	writeClaudeView(w, view)
}

func (s *Server) postClaudeAction(w http.ResponseWriter, r *http.Request) {
	f, ok := s.features(w)
	if !ok {
		return
	}
	// The raw JSON editor may save a settings.json larger than the default
	// 64 KB body limit (the official schema has several hundred keys), so
	// this endpoint allows up to 1 MB.
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	var act ClaudeAction
	if err := dec.Decode(&act); err != nil {
		writeError(w, http.StatusBadRequest, "请求内容无效：需要 {action, path?, value?, settings?}")
		return
	}
	view, err := f.ClaudeAction(r.PathValue("id"), act)
	if err != nil {
		status, msg := classify(err)
		writeError(w, status, msg)
		return
	}
	writeClaudeView(w, view)
}

func (s *Server) getSandboxExitIP(w http.ResponseWriter, r *http.Request) {
	f, ok := s.features(w)
	if !ok {
		return
	}
	info, err := f.ExitIP(r.Context(), r.PathValue("id"), "")
	if err != nil {
		status, msg := classify(err)
		writeError(w, status, msg)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"exit": info})
}

func (s *Server) getEgressExitIP(w http.ResponseWriter, r *http.Request) {
	f, ok := s.features(w)
	if !ok {
		return
	}
	ctx := r.Context()
	if r.URL.Query().Get("refresh") == "1" {
		ctx = context.WithValue(ctx, freshEgressProbeKey{}, true)
	}
	info, err := f.ExitIP(ctx, "", r.PathValue("id"))
	if err != nil {
		status, msg := classify(err)
		writeError(w, status, msg)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"exit": info})
}

func (s *Server) getLiveExit(w http.ResponseWriter, r *http.Request) {
	f, ok := s.features(w)
	if !ok {
		return
	}
	report, err := f.LiveExit(r.Context(), strings.TrimSpace(r.URL.Query().Get("sandbox")))
	if err != nil {
		status, msg := classify(err)
		writeError(w, status, msg)
		return
	}
	writeJSON(w, http.StatusOK, report)
}
