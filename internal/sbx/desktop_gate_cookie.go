package sbx

import (
	"crypto/subtle"
	"net/http"
	"regexp"
)

var webviewCookieName = regexp.MustCompile(`^lee_[A-Za-z0-9_]{1,80}$`)
var webviewCookieValue = regexp.MustCompile(`^[0-9a-f]{64}$`)

func (s *Server) bindPrivateWebView(name, value string) error {
	if s.desktop == nil || s.token == "" || !webviewCookieName.MatchString(name) || !webviewCookieValue.MatchString(value) || value == s.token || value == s.desktop.focus {
		return ErrDesktopRequired
	}
	peer := &desktopPeer{perRequest: true, accepts: func(r *http.Request) bool {
		cookies := r.CookiesNamed(name)
		return len(cookies) == 1 && subtle.ConstantTimeCompare([]byte(cookies[0].Value), []byte(value)) == 1
	}}
	if !s.desktop.peer.CompareAndSwap(nil, peer) {
		return ErrDesktopRequired
	}
	return nil
}
