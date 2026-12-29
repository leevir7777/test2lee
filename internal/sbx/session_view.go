package sbx

import (
	"encoding/json"
	"fmt"
	"net/http"
)

// Stable per-sandbox UI state, independent of the ephemeral loopback port.
// No prompt, transcript, local directory or search string is persisted here.
type SessionView struct {
	Filter    string   `json:"filter"`
	Grouped   bool     `json:"grouped"`
	Collapsed []string `json:"collapsed"`
	Pinned    []string `json:"pinned"`
	SortBy    string   `json:"sort_by"`
	Ascending bool     `json:"ascending"`
	HideEmpty bool     `json:"hide_empty"`
	HideMeta  bool     `json:"hide_meta"`
}

func (s *Service) sessionView(id string, input *SessionView) (SessionView, error) {
	view := SessionView{Filter: "active", Grouped: true, Collapsed: []string{}}
	sb, e := s.get(id)
	if e != nil {
		return view, e
	}
	key := "session-view:" + sb.ID
	if input == nil {
		raw, e := s.Store.Setting(key)
		if e != nil {
			return view, e
		}
		if raw != "" {
			if e = json.Unmarshal([]byte(raw), &view); e != nil {
				return view, e
			}
		}
	} else {
		view = *input
	}
	switch view.Filter {
	case "active", "all", "archived":
	default:
		return view, fmt.Errorf("%w: 不支持的会话筛选", ErrInvalid)
	}
	if view.SortBy == "" {
		view.SortBy = "updated_at"
	}
	switch view.SortBy {
	case "updated_at", "title", "project", "bytes":
	default:
		return view, ErrInvalid
	}
	if len(view.Pinned) > 2048 {
		return view, ErrInvalid
	}
	seen := map[string]bool{}
	pins := []string{}
	for _, sid := range view.Pinned {
		if !safeSessionID(sid) || sid == "." || sid == ".." {
			return view, ErrInvalid
		}
		if !seen[sid] {
			seen[sid] = true
			pins = append(pins, sid)
		}
	}
	view.Pinned = pins
	if len(view.Collapsed) > 1024 {
		return view, ErrInvalid
	}
	groups, e := s.Store.listSessionGroups(sb.ID)
	if e != nil {
		return view, e
	}
	allowed := map[string]bool{"__ungrouped__": true}
	for _, g := range groups {
		allowed[g.ID] = true
	}
	out := []string{}
	for _, gid := range view.Collapsed {
		if allowed[gid] {
			out = append(out, gid)
			delete(allowed, gid)
		}
	}
	view.Collapsed = out
	if input != nil {
		b, err := json.Marshal(view)
		if err != nil {
			return view, err
		}
		if err = s.Store.SetSetting(key, string(b)); err != nil {
			return view, err
		}
	}
	return view, nil
}
func (s *Server) sessionViewHTTP(w http.ResponseWriter, r *http.Request) {
	svc, ok := s.backend.(*Service)
	if !ok || svc.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "会话视图不可用")
		return
	}
	var input *SessionView
	if r.Method == http.MethodPost {
		input = &SessionView{}
		if !decode(w, r, input) {
			return
		}
	}
	view, err := svc.sessionView(r.PathValue("id"), input)
	if err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, view)
}
