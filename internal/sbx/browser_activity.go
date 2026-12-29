package sbx

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type activityEntry struct {
	Name  string `json:"name"`
	Stamp string `json:"stamp"`
	Info  string `json:"info"`
}

// Deliberately omit query strings, page titles, local paths and download URLs.
// Only open the selected sandbox's Chromium DB in read-only mode on demand.
func (s *Service) browserActivity(ctx context.Context, id, kind string) ([]activityEntry, error) {
	if !loginIdentifier.MatchString(id) {
		return nil, ErrInvalid
	}
	sb, e := s.Store.GetSandbox(id)
	if e != nil {
		return nil, e
	}
	query := "SELECT url, last_visit_time, visit_count FROM urls WHERE hidden=0 ORDER BY last_visit_time DESC LIMIT 100"
	switch kind {
	case "downloads":
		query = "SELECT target_path, start_time, received_bytes FROM downloads ORDER BY start_time DESC LIMIT 100"
	case "history":
	default:
		return nil, ErrInvalid
	}
	root := browserProfileDir(s.Paths, sb.ID)
	file := filepath.Join(root, "Default", "History")
	list := []activityEntry{}
	st, e := os.Lstat(file)
	if os.IsNotExist(e) {
		return list, nil
	}
	if e != nil || !st.Mode().IsRegular() {
		return nil, ErrInvalid
	}
	base, e := filepath.EvalSymlinks(s.Paths.BrowsersDir())
	if e != nil {
		return nil, ErrInvalid
	}
	resolved, e := filepath.EvalSymlinks(file)
	if e != nil || !strings.EqualFold(filepath.Clean(resolved), filepath.Join(base, sb.ID, "fingerprint-profile", "Default", "History")) {
		return nil, ErrInvalid
	}
	path := filepath.ToSlash(file)
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	uri := url.URL{Scheme: "file", Path: path, RawQuery: "mode=ro&_pragma=query_only(1)&_pragma=busy_timeout(500)"}
	db, e := sql.Open("sqlite", uri.String())
	if e != nil {
		return nil, e
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	rows, e := db.QueryContext(ctx, query)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	for rows.Next() {
		var raw string
		var us, n int64
		if e = rows.Scan(&raw, &us, &n); e != nil {
			return nil, e
		}
		x := activityEntry{}
		if us > 0 {
			x.Stamp = time.UnixMicro(us - 11644473600000000).Local().Format("2006-01-02 15:04")
		}
		if kind == "history" {
			parsed, e := url.Parse(raw)
			if e != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Hostname() == "" {
				continue
			}
			x.Name = parsed.Hostname()
			x.Info = fmt.Sprintf("%d 次", n)
		} else {
			x.Name = filepath.Base(strings.ReplaceAll(raw, "\\", "/"))
			x.Info = fmt.Sprintf("%d B", n)
		}
		list = append(list, x)
	}
	return list, rows.Err()
}

func (srv *Server) readBrowserActivity(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	svc, ok := srv.backend.(*Service)
	if !ok || srv.token == "" || r.Header.Get("X-Lee-Token") != srv.token {
		writeError(w, 403, "需要桌面授权")
		return
	}
	rows, e := svc.browserActivity(r.Context(), r.PathValue("id"), r.URL.Query().Get("kind"))
	if e != nil {
		writeError(w, 409, "无法读取该沙箱的浏览器记录，请在关闭浏览器后重试")
		return
	}
	writeJSON(w, 200, map[string]any{"items": rows})
}
