package sbx

import (
	"encoding/json"
	"strings"
)

// Notice is one entry in the notification centre.
type Notice struct {
	ID        string `json:"id"`
	Level     string `json:"level"` // info | warning | error
	Title     string `json:"title"`
	Body      string `json:"body,omitempty"`
	Message   string `json:"message,omitempty"`
	SandboxID string `json:"sandbox_id,omitempty"`
	CreatedAt string `json:"created_at"`
	Read      bool   `json:"read"`
}

const noticesKey = "notifications"

// Notices returns notifications newest first.
func (s *Service) Notices(limit int) []Notice {
	out := s.loadNotices()
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	for i := range out {
		out[i].Title = redactCredentials(out[i].Title)
		out[i].Body = redactCredentials(out[i].Body)
		out[i].Message = redactCredentials(out[i].Message)
		if out[i].Message == "" {
			out[i].Message = out[i].Body
		}
	}
	return out
}

func (s *Service) loadNotices() []Notice {
	out := []Notice{}
	if raw, err := s.Store.Setting(noticesKey); err == nil && raw != "" {
		_ = json.Unmarshal([]byte(raw), &out)
	}
	return out
}

// UnreadNoticeCount counts unread notifications.
func (s *Service) UnreadNoticeCount() int {
	n := 0
	for _, item := range s.loadNotices() {
		if !item.Read {
			n++
		}
	}
	return n
}

// AddNotice prepends a notification, keeping at most 100 entries.
func (s *Service) AddNotice(level, title, body, sandboxID string) Notice {
	if level != "warning" && level != "error" {
		level = "info"
	}
	body = redactCredentials(strings.TrimSpace(body))
	n := Notice{ID: NewID(), Level: level, Title: redactCredentials(strings.TrimSpace(title)), Body: body, Message: body, SandboxID: sandboxID, CreatedAt: now()}
	all := append([]Notice{n}, s.loadNotices()...)
	if len(all) > 100 {
		all = all[:100]
	}
	if b, err := json.Marshal(all); err == nil {
		_ = s.Store.SetSetting(noticesKey, string(b))
	}
	return n
}

// MarkNoticeRead marks one notice (or all when id is empty) as read.
func (s *Service) MarkNoticeRead(id string) {
	all := s.loadNotices()
	changed := false
	for i := range all {
		if (id == "" || all[i].ID == id) && !all[i].Read {
			all[i].Read = true
			changed = true
		}
	}
	if changed {
		if b, err := json.Marshal(all); err == nil {
			_ = s.Store.SetSetting(noticesKey, string(b))
		}
	}
}

// ClearNotices removes all notifications.
func (s *Service) ClearNotices() { _ = s.Store.SetSetting(noticesKey, "[]") }
