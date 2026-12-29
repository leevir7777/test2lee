package sbx

import "strings"

const guestProxyAdvice = "请保存工作并重启此沙箱，再打开新终端。若仍失败，请检查 WSL 到所示代理端口的访问权限。"

// A TLS or CONNECT response proves that a listener answered, even if
// curl reported time_connect=0. Do not blame the local hop in that case.
func failedGuestTCP(class string, reads []GuestIPAttempt) bool {
	if len(reads) == 0 || (class != ErrClassTimeout && class != ErrClassProxyAbsent) {
		return false
	}
	for _, read := range reads {
		t := read.Transport
		if t == nil || t.Phase != "proxy_tcp" || t.HTTP != 0 || t.Connect != 0 || t.TCPMS != 0 || (t.RC != 28 && t.RC != 7) {
			return false
		}
	}
	return true
}

// GuestIPAttempt contains only a built-in provider name, numeric measurements
// and local categories. Never publish the guest output, target URL or proxy.
type GuestIPAttempt struct {
	Provider   string                `json:"provider"`
	Limit      int                   `json:"limit_s"`
	DurationMS int64                 `json:"duration_ms"`
	ErrorClass string                `json:"error_class,omitempty"`
	Transport  *ClaudeProbeTransport `json:"transport,omitempty"`
}

// The first line is emitted by the local wrapper from curl write-out fields.
// Only a complete successful request may contribute its response body.
// The last result indicates that a different IP service may be consulted.
func guestIPReply(out string, runErr error, row *GuestIPAttempt) (string, string, bool) {
	const marker = "LEE_IP "
	if !strings.HasPrefix(out, marker) {
		// Older guest integrations returned just the address or a curl error.
		if runErr == nil {
			return out, "", false
		}
		diagnostic := out + " " + runErr.Error()
		class := rc7ClassifyGuestCurl(runErr, diagnostic)
		return "", class, retryGuestExit(class, diagnostic)
	}
	line, body, ok := strings.Cut(out[len(marker):], "\n")
	if !ok || len(line) > 160 || strings.Contains(line, " ERR=") {
		return "", ErrClassProtocol, false
	}
	tr, _ := parseClaudeTransport(strings.TrimSuffix(line, "\r") + " ERR=")
	if tr == nil {
		return "", ErrClassProtocol, false
	}
	row.Transport = tr
	if tr.Connect == 407 || tr.HTTP == 407 {
		return "", ErrClassAuth, false
	}
	if tr.Connect != 0 && tr.Connect != 200 {
		return "", ErrClassUpstream, false
	}
	switch tr.RC {
	case 35, 51, 58, 59, 60, 66, 77, 80, 82, 83, 90, 91:
		return "", ErrClassTLS, false
	case 5, 6:
		return "", ErrClassDNS, false
	case 7:
		return "", ErrClassProxyAbsent, false
	}
	if tr.HTTP != 0 && tr.HTTP != 200 {
		transient := tr.HTTP == 429 || tr.HTTP == 502 || tr.HTTP == 503 || tr.HTTP == 504
		return "", ErrClassUpstream, transient && tr.Connect == 200 && tr.TLSMS > 0
	}
	switch tr.RC {
	case 28:
		return "", ErrClassTimeout, true
	case 52:
		return "", ErrClassUpstream, true
	case 0:
		if runErr != nil || tr.Phase != "response" || tr.HTTP != 200 || tr.Connect != 200 || tr.TCPMS <= 0 || tr.TLSMS < tr.TCPMS || tr.FirstMS < tr.TLSMS || tr.TotalMS < tr.FirstMS {
			return "", ErrClassProtocol, false
		}
		return body, "", false
	default:
		return "", ErrClassUpstream, false
	}
}
