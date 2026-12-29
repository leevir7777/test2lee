package sbx

import (
	"errors"
	"testing"
)

func TestClassifyProxyTransportStatusTokenBoundary(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{
			name: "tls error with target port containing 407 is not auth",
			err:  errors.New(`Get "https://127.0.0.1:52407": tls: failed to verify certificate: x509: certificate signed by unknown authority`),
			want: ErrClassTLS,
		},
		{
			name: "proxy port containing 407 on dial refused is absent not auth",
			err:  errors.New("dial tcp 127.0.0.1:52407: connectex: No connection could be made because the target machine actively refused it."),
			want: ErrClassProxyAbsent,
		},
		{
			name: "dial error with port containing 502 is not upstream",
			err:  errors.New("dial tcp 127.0.0.1:15022: connectex: No connection could be made because the target machine actively refused it."),
			want: ErrClassProxyAbsent,
		},
		{
			name: "standalone 407 is auth",
			err:  errors.New("socks connect failed: HTTP status 407 Proxy Authentication Required"),
			want: ErrClassAuth,
		},
		{
			name: "standalone 502 is upstream",
			err:  errors.New("HTTP/1.1 502 Bad Gateway"),
			want: ErrClassUpstream,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := classifyProxyTransportError(tc.err, ""); got != tc.want {
				t.Fatalf("classifyProxyTransportError(%q) = %q, want %q", tc.err, got, tc.want)
			}
		})
	}
}
