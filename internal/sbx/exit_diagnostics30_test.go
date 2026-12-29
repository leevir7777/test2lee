package sbx

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptrace"
	"strings"
	"testing"
	"time"
)

func TestExitDiagnostics30(t *testing.T) {
	for _, sc := range []string{"tls", "timeout", "invalid", "big", "success"} {
		t.Run(sc, func(t *testing.T) {
			client := &http.Client{Transport: exitRound12(func(req *http.Request) (*http.Response, error) {
				trace := httptrace.ContextClientTrace(req.Context())
				trace.TLSHandshakeStart()
				if req.URL.Host == "ipinfo.io" {
					switch sc {
					case "timeout":
						return nil, context.DeadlineExceeded
					case "tls":
						return &http.Response{StatusCode: 429, Body: io.NopCloser(strings.NewReader(""))}, nil
					case "success":
						return nil, errors.New("upstream reset")
					case "invalid":
						return exitBody12("no data")
					case "big":
						return nil, context.DeadlineExceeded
					}
				}
				if sc == "tls" {
					return nil, errors.New("x509: unknown certificate")
				}
				trace.TLSHandshakeDone(tls.ConnectionState{HandshakeComplete: true, VerifiedChains: [][]*x509.Certificate{{}}}, nil)
				if sc == "success" {
					return exitBody12("203.0.113.5")
				}
				if sc == "big" {
					return exitBody12("203.0.113.5" + strings.Repeat(" ", 65536) + "unexpected")
				}
				return &http.Response{StatusCode: 503, Body: io.NopCloser(strings.NewReader(""))}, nil
			})}
			var m nodeMeasurements
			info, n, err := strictExitMeasured(t.Context(), client, 5*time.Second, &m)
			d := m.snapshot(false, err)
			if sc == "success" {
				if err != nil || n != 2 || !d.TLSVerified || d.HTTPStatus != 200 || info.IP == "" {
					t.Fatal("lost successful trace")
				}
				return
			}
			if err == nil || info.IP != "" || !d.TLSStarted || d.TLSVerified || d.ProviderLimited != (sc == "tls") || (sc == "invalid" && d.HTTPStatus != 200) || (sc != "invalid" && d.HTTPStatus != 0) {
				t.Fatalf("misattributed TLS or HTTP to the selected failure %+v", d)
			}
		})
	}
}
