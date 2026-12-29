package sbx

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	claudeRouteBudget = 40 * time.Second
	guestIPBudget     = 26 * time.Second
	// Reserve startup and cleanup time for the guest, even if both reads
	// use their entire allowance. A caller's earlier deadline still wins.
	sandboxExitBudget = claudeRouteBudget + guestIPBudget + 9*time.Second
)

// Only numeric results and locally assigned categories are retained.
// Timings are cumulative from the start of each diagnostic GET.
type ClaudePreviousRead struct {
	Phase   string  `json:"phase"`
	HTTP    int     `json:"http"`
	Connect int     `json:"connect"`
	RC      int     `json:"rc"`
	Limit   int     `json:"limit_s"`
	TotalMS float64 `json:"total_ms"`
}

type ClaudeProbeTransport struct {
	Previous []ClaudePreviousRead `json:"previous,omitempty"`
	Phase    string               `json:"phase"`
	HTTP     int                  `json:"http"`
	Connect  int                  `json:"connect"`
	RC       int                  `json:"rc"`
	TCPMS    float64              `json:"tcp_ms"`
	TLSMS    float64              `json:"tls_ms"`
	FirstMS  float64              `json:"first_ms"`
	TotalMS  float64              `json:"total_ms"`
}

// An incomplete history is never used as evidence. Only the independently
// parsed final response can determine connectivity and authentication.
func previousClaudeReads(stderr string, attempts int) []ClaudePreviousRead {
	if attempts < 2 || attempts > 4 {
		return nil
	}
	const marker = "LEE_READS="
	pos := strings.LastIndex(stderr, marker)
	if pos < 0 || pos > 0 && stderr[pos-1] != ' ' {
		return nil
	}
	raw := stderr[pos+len(marker):]
	if len(raw) > 256 || !strings.HasSuffix(raw, ";") {
		return nil
	}
	rows := strings.Split(strings.TrimSuffix(raw, ";"), ";")
	if len(rows) != attempts-1 {
		return nil
	}
	out := make([]ClaudePreviousRead, 0, len(rows))
	for i, row := range rows {
		b, code, ok := strings.Cut(row, " ")
		if !ok || strings.Contains(code, "ERR=") {
			return nil
		}
		tr, _ := parseClaudeTransport(code + " ERR=")
		if tr == nil {
			return nil
		}
		want := 6
		if i > 0 {
			want = 10
			if out[0].RC == 28 && out[0].Phase == "tls_pending" && out[0].Connect == 200 {
				want = 5
			}
		}
		if b != strconv.Itoa(want) || i == 2 && want != 5 {
			return nil
		}
		transient := (tr.RC == 28 || tr.RC == 52) && tr.HTTP == 0 && (tr.Connect == 0 || tr.Connect == 200)
		gateway := tr.RC == 0 && (tr.HTTP == 502 || tr.HTTP == 503 || tr.HTTP == 504)
		if !transient && !gateway {
			return nil
		}
		out = append(out, ClaudePreviousRead{Phase: tr.Phase, HTTP: tr.HTTP, Connect: tr.Connect, RC: tr.RC, Limit: want, TotalMS: tr.TotalMS})
	}
	return out
}

const curlSeconds = " ([0-9]{1,4}[.][0-9]{6})"

var claudeTransportLine = regexp.MustCompile("^(000|[1-5][0-9]{2}) (000|[1-5][0-9]{2})" + strings.Repeat(curlSeconds, 4) + " RC=([0-9]{1,3})$")

func parseClaudeTransport(line string) (*ClaudeProbeTransport, string) {
	prefix, stderr, ok := strings.Cut(line, " ERR=")
	m := claudeTransportLine.FindStringSubmatch(prefix)
	if !ok || m == nil {
		return nil, ""
	}
	ms := func(seconds string) float64 {
		us, _ := strconv.ParseInt(strings.Replace(seconds, ".", "", 1), 10, 64)
		return float64(us) / 1000
	}
	t := &ClaudeProbeTransport{
		HTTP: atoiSafe(m[1]), Connect: atoiSafe(m[2]), RC: atoiSafe(m[7]),
		TCPMS: ms(m[3]), TLSMS: ms(m[4]), FirstMS: ms(m[5]), TotalMS: ms(m[6]),
	}
	switch {
	case t.Connect == 0 && t.TCPMS == 0:
		t.Phase = "proxy_tcp"
	case t.Connect == 0:
		t.Phase = "connect_pending"
	case t.Connect < 200 || t.Connect >= 300:
		t.Phase = "connect_rejected"
	case t.TLSMS == 0:
		t.Phase = "tls_pending"
	case t.HTTP == 0:
		t.Phase = "tls_complete"
	case t.RC != 0:
		t.Phase = "response_incomplete"
	default:
		t.Phase = "response"
	}
	return t, stderr
}

func (t *ClaudeProbeTransport) summary() string {
	phase := map[string]string{
		"proxy_tcp":           "未建立代理 TCP 连接",
		"connect_pending":     "已连接代理，CONNECT 未完成",
		"connect_rejected":    "代理未接受 CONNECT",
		"tls_pending":         "CONNECT 已完成，TLS 未完成",
		"tls_complete":        "TLS 已完成，未收到 HTTP 状态",
		"response_incomplete": "已收到 HTTP 状态，传输未完成",
		"response":            "已收到 HTTP 应答",
	}[t.Phase]
	return fmt.Sprintf("%s（curl RC=%d，CONNECT %03d，HTTP %03d，%.3f ms）", phase, t.RC, t.Connect, t.HTTP, t.TotalMS)
}
