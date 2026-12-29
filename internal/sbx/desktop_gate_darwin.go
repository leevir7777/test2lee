package sbx

// BindDarwinWebView pairs one nonpersistent WKWebView with this workbench.
// The cookie alone is not a bearer token for API requests.
func (s *Server) BindDarwinWebView(cookieName, cookieValue string) error {
	return s.bindPrivateWebView(cookieName, cookieValue)
}
