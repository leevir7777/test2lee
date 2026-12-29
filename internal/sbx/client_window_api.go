package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
)

// Only opaque per-workbench tokens leave the host. The webview cannot select
// a PID, HWND, profile, execution path or force flag.
type clientWindowID struct {
	box, created, kind string
	pid                int
	born               int64
	view               browserUpdateWindow
	cookie             uintptr
}
type clientWindow struct {
	id     clientWindowID
	Kind   string `json:"kind"`
	Number int    `json:"number"`
	State  string `json:"state"`
	Token  string `json:"token"`
}
type clientWindowRegistry struct {
	scan  sync.Mutex
	mu    sync.Mutex
	boxes map[string][]clientWindow
}

func (reg *clientWindowRegistry) publish(box string, rows []clientWindow) []clientWindow {
	reg.mu.Lock()
	defer reg.mu.Unlock()
	if reg.boxes == nil {
		reg.boxes = make(map[string][]clientWindow)
	}
	prior := reg.boxes[box]
	high := map[string]int{}
	for _, v := range prior {
		high[v.Kind] = max(high[v.Kind], v.Number)
	}
	for i := range rows {
		row := &rows[i]
		row.Kind = row.id.kind
		for _, old := range prior {
			if old.id == row.id {
				row.Token, row.Number = old.Token, old.Number
				break
			}
		}
		if row.Token == "" {
			high[row.Kind]++
			row.Number = high[row.Kind]
			row.Token = newAPIToken()
		}
	}
	slices.SortStableFunc(rows, func(a, b clientWindow) int {
		if a.Kind != b.Kind {
			return strings.Compare(a.Kind, b.Kind)
		}
		return a.Number - b.Number
	})
	if len(rows) == 0 {
		delete(reg.boxes, box)
	} else {
		reg.boxes[box] = rows
	}
	return rows
}

func (s *Server) readClientWindows(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	svc, ok := s.backend.(*Service)
	if !ok || s.desktop == nil || s.token == "" {
		writeError(w, 403, "请从工作台管理窗口")
		return
	}
	reg := &s.clientWindows
	box, err := svc.Store.GetSandbox(r.PathValue("id"))
	if err != nil {
		writeError(w, 404, "沙箱不存在")
		return
	}
	// Serialize enumeration and marker creation. Do not block actions
	// while waiting on a slow WebView response.
	reg.scan.Lock()
	rows, err := svc.collectWindows(r.Context(), box)
	if err == nil {
		rows = reg.publish(box.ID, rows)
	}
	reg.scan.Unlock()
	if err != nil {
		writeError(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"windows": rows})
}

var errClientWindowChanged = errors.New("窗口或会话已变化，请刷新后重试")

func (s *Server) clientWindowRequest(w http.ResponseWriter, r *http.Request, id, action string) {
	svc, ok := s.backend.(*Service)
	if !ok || s.desktop == nil || s.token == "" {
		writeError(w, 403, "请从工作台管理窗口")
		return
	}
	var req struct {
		Token string `json:"token"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
	dec.DisallowUnknownFields()
	if dec.Decode(&req) != nil || dec.Decode(new(any)) != io.EOF || !validDesktopRestartToken(req.Token) {
		writeError(w, 400, "窗口请求无效")
		return
	}
	reg := &s.clientWindows
	reg.mu.Lock()
	var target clientWindowID
	for _, v := range reg.boxes[id] {
		if v.Token == req.Token {
			target = v.id
			break
		}
	}
	reg.mu.Unlock()
	if target.box != id || target.kind == "" {
		writeError(w, 409, errClientWindowChanged.Error())
		return
	}
	s.stream(w, r, func(ctx context.Context, log func(string)) (map[string]any, error) {
		return nil, svc.controlWindow(s.stopContext(ctx), target, action == "window-close", log)
	})
}
