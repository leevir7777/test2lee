package sbx

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
)

func browserCheckTargets(extended bool) []string {
	targets := []string{"https://api.ipify.org/", "https://ipinfo.io/ip"}
	if extended {
		targets = append(targets, "https://ifconfig.me/ip", "https://icanhazip.com/", "https://ifconfig.co/ip")
	}
	return targets
}

func isBrowserCheckSet(pages []string) bool {
	return slices.Equal(pages, browserCheckTargets(len(pages) == 5))
}

// Only the temporary page check uses this stream. Neither Chromium error
// text, debugger IDs, visited URLs nor navigation content leave the worker.
type browserPageEvent struct {
	Index     int
	Code      uint8
	ElapsedMS int64
}

const (
	pageCommitted uint8 = iota + 1
	pageNoResponse
	pageTimedOut
	pageCertificate
	pageTLS
	pageProxy
	pageProxyAuth
	pageDNS
	pageDisconnected
	pageBlocked
	pageCancelled
	pageHTTP
	pageUnknown
	pageObserver
)

var browserPageFailures = map[uint8]struct{ phase, class string }{
	pageNoResponse:   {"response", "empty_response"},
	pageTimedOut:     {"navigation", "timeout"},
	pageCertificate:  {"tls", "certificate_error"},
	pageTLS:          {"tls", "tls_failed"},
	pageProxy:        {"proxy", "proxy_failed"},
	pageProxyAuth:    {"proxy", "auth_failed"},
	pageDNS:          {"dns", "dns_failed"},
	pageDisconnected: {"connection", "connection_failed"},
	pageBlocked:      {"navigation", "blocked"},
	pageCancelled:    {"navigation", "cancelled"},
	pageHTTP:         {"response", "http_error"},
	pageUnknown:      {"navigation", "navigation_failed"},
	pageObserver:     {"inspection", "inspection_failed"},
}

func browserNavigationCode(raw json.RawMessage, err error) uint8 {
	var nav struct{ ErrorText, FrameID string }
	if err != nil || json.Unmarshal(raw, &nav) != nil {
		return pageObserver
	}
	if nav.ErrorText == "" {
		if nav.FrameID != "" {
			return pageCommitted
		}
		return pageObserver
	}
	code := strings.TrimPrefix(nav.ErrorText, "net::")
	switch code {
	case "ERR_EMPTY_RESPONSE":
		return pageNoResponse
	case "ERR_TIMED_OUT", "ERR_CONNECTION_TIMED_OUT":
		return pageTimedOut
	case "ERR_PROXY_AUTH_REQUESTED", "ERR_PROXY_AUTH_UNSUPPORTED", "ERR_UNEXPECTED_PROXY_AUTH":
		return pageProxyAuth
	case "ERR_PROXY_CONNECTION_FAILED", "ERR_TUNNEL_CONNECTION_FAILED", "ERR_PROXY_CERTIFICATE_INVALID",
		"ERR_SOCKS_CONNECTION_FAILED", "ERR_SOCKS_CONNECTION_HOST_UNREACHABLE", "ERR_NO_SUPPORTED_PROXIES", "ERR_MANDATORY_PROXY_CONFIGURATION_FAILED":
		return pageProxy
	case "ERR_NAME_NOT_RESOLVED", "ERR_NAME_RESOLUTION_FAILED", "ERR_DNS_TIMED_OUT", "ERR_DNS_SERVER_FAILED":
		return pageDNS
	case "ERR_CONNECTION_RESET", "ERR_CONNECTION_REFUSED", "ERR_CONNECTION_CLOSED", "ERR_CONNECTION_ABORTED",
		"ERR_CONNECTION_FAILED", "ERR_ADDRESS_UNREACHABLE", "ERR_NETWORK_CHANGED", "ERR_INTERNET_DISCONNECTED":
		return pageDisconnected
	case "ERR_BLOCKED_BY_CLIENT", "ERR_BLOCKED_BY_ADMINISTRATOR", "ERR_BLOCKED_BY_RESPONSE", "ERR_ACCESS_DENIED":
		return pageBlocked
	case "ERR_ABORTED":
		return pageCancelled
	case "ERR_HTTP_RESPONSE_CODE_FAILURE":
		return pageHTTP
	}
	if strings.HasPrefix(code, "ERR_CERT_") || code == "ERR_SSL_PINNED_KEY_NOT_IN_CERT_CHAIN" {
		return pageCertificate
	}
	if strings.HasPrefix(code, "ERR_SSL_") || strings.HasPrefix(code, "ERR_TLS_") {
		return pageTLS
	}
	return pageUnknown
}

// Keep the single original Page.navigate request alive for the check, not
// just the usual 2.5 s CDP command deadline. A reply never proves page success.
func (s *tzCDP) observeCheckNavigation(index int, sessionID, target string, events chan<- browserPageEvent) error {
	start := time.Now()
	wait, err := s.request(sessionID, "Page.navigate", map[string]any{"url": target})
	if err != nil {
		return errors.New("浏览器启动页导航请求发送失败")
	}
	go func() {
		raw, err := wait(start.Add(70 * time.Second))
		events <- browserPageEvent{Index: index, Code: browserNavigationCode(raw, err), ElapsedMS: time.Since(start).Milliseconds()}
	}()
	return nil
}

func readBrowserPageEvents(decoder *json.Decoder, count int, events chan<- browserPageEvent) {
	defer close(events)
	var seen [5]bool
	for range count {
		var e browserPageEvent
		if decoder.Decode(&e) != nil || e.Index < 0 || e.Index >= count || e.Index >= len(seen) || seen[e.Index] ||
			e.Code < pageCommitted || e.Code > pageObserver || e.ElapsedMS < 0 || e.ElapsedMS > 70000 {
			return
		}
		seen[e.Index] = true
		events <- e
	}
}

func (w *browserDocumentWatch) collectEvents() {
	for {
		select {
		case e, open := <-w.reports:
			if !open {
				// A truncated or malformed report stream cannot establish a
				// navigation timeout. Preserve any valid, earlier replies.
				for i := range w.targets {
					if w.events[i].Code == 0 {
						w.events[i] = browserPageEvent{Index: i, Code: pageObserver}
					}
				}
				return
			}
			if e.Index >= 0 && e.Index < len(w.events) {
				w.events[e.Index] = e
			}
		default:
			return
		}
	}
}

// Diagnostics explain missing documents, never supply a positive IP or a
// successful page. Missing observations are distinct from Chromium timeouts.
func (w *browserDocumentWatch) applyDiagnostics(result *BrowserCheck) error {
	w.collectEvents()
	for i := range result.Pages {
		p, e := &result.Pages[i], w.events[i]
		p.NavigationMS = e.ElapsedMS
		p.Retried, p.FirstTimeoutMS = w.retried[i], w.firstTimeout[i]
		if p.State == "no_document" && w.headers[i] != 0 {
			p.HTTP = w.headers[i]
		}
		failure, failed := browserPageFailures[e.Code]
		switch {
		case p.HTTP != 0 && p.HTTP != 200:
			p.State, p.Phase, p.ErrorClass = "http_error", "response", "http_error"
		case p.State != "no_document":
			if failed && e.Code != pageObserver {
				return w.documentIssue(i, docNavigationConflict)
			}
			p.Phase = "document"
		case failed:
			p.Phase, p.ErrorClass = failure.phase, failure.class
		case w.inspecting[i]:
			p.Phase, p.ErrorClass = "inspection", "inspection_failed"
		case e.Code == pageCommitted || p.HTTP == 200:
			p.Phase, p.ErrorClass = "document", "document_unavailable"
		case w.expired:
			p.Phase, p.ErrorClass = "navigation", "observation_timeout"
		default:
			p.Phase, p.ErrorClass = "navigation", "unconfirmed"
		}
	}
	return nil
}
