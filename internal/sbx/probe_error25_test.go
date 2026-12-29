package sbx

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestCurrentProxyFailure25(t *testing.T) {
	for _, tc := range []struct {
		name                string
		err                 error
		log, class, message string
	}{
		{"timeout", fmt.Errorf("TLS read: %w", context.DeadlineExceeded), "REALITY authentication failed", ErrClassTimeout, "超时"},
		{"cancel", fmt.Errorf("request: %w", context.Canceled), "x509 certificate", ErrClassCancelled, "取消"},
		{"deadline", context.DeadlineExceeded, "certificate expired", ErrClassTimeout, "超时"},
		{"denial", exitHTTPError(403), "REALITY authentication failed", ErrClassUpstream, "403"},
		{"quota", exitHTTPError(429), "certificate expired", ErrClassUpstream, "429"},
		{"auth", exitHTTPError(407), "certificate expired", ErrClassAuth, "407"},
		{"certificate", errors.New("tls: failed to verify certificate"), "", ErrClassTLS, "证书"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := classifyProxyTransportError(tc.err, tc.log); got != tc.class {
				t.Errorf("class %q want %q", got, tc.class)
			}
			if msg := friendlyProxyFailure(tc.log, tc.err); !strings.Contains(msg, tc.message) {
				t.Errorf("message %q", msg)
			}
		})
	}
}
