package sbx

import (
	"bufio"
	"context"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

type cliEventEvidence struct {
	matched bool
	text    string
}

// Only called after pin verification. Exercise the same listener from the
// Windows side without resolving a name, using system proxies or sending any
// credentials. A 407 is evidence of a challenge, not of upstream connectivity.
func cliHostChallenge(parent context.Context, spec GuestProxySpec) bool {
	ip := net.ParseIP(spec.Host)
	if ip.To4() == nil || !(ip.IsPrivate() || ip.IsLoopback()) || ip.String() != spec.Host || spec.Port < 1 || spec.Port > 65535 {
		return false
	}
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp4", net.JoinHostPort(spec.Host, strconv.Itoa(spec.Port)))
	if err != nil {
		return false
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if conn.SetDeadline(deadline) != nil {
		return false
	}
	if _, err = io.WriteString(conn, "CONNECT example.invalid:443 HTTP/1.1\r\nHost: example.invalid:443\r\n\r\n"); err != nil {
		return false
	}
	line, err := bufio.NewReader(io.LimitReader(conn, 1024)).ReadString('\n')
	f := strings.Fields(line)
	return err == nil && ctx.Err() == nil && len(f) >= 2 && (f[0] == "HTTP/1.1" || f[0] == "HTTP/1.0") && f[1] == "407"
}

// Counters are shared by WSL distributions. An increase is only evidence
// of traffic on this exact allow rule. It never authorizes a firewall change.
func cliAllowPackets(out string, spec GuestProxySpec) (uint64, bool) {
	var n uint64
	var found bool
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) > 3 && f[0] == "meta" && f[1] == "skuid" {
			f = f[3:]
		}
		if len(f) != 14 || f[0] != "ip" || f[1] != "daddr" || f[2] != spec.Host ||
			f[3] != "tcp" || f[4] != "dport" || f[5] != strconv.Itoa(spec.Port) ||
			f[6] != "counter" || f[7] != "packets" || f[9] != "bytes" ||
			f[11] != "accept" || f[12] != "comment" || f[13] != "\"host-proxy-only\"" {
			continue
		}
		packets, err := strconv.ParseUint(f[8], 10, 64)
		_, sizeErr := strconv.ParseUint(f[10], 10, 64)
		if err != nil || sizeErr != nil || found {
			return 0, false
		}
		n, found = packets, true
	}
	return n, found
}

func (s *Service) cliAllowSample(ctx context.Context, sb *Sandbox, spec GuestProxySpec) (uint64, bool) {
	out, err := s.runtime.guestAgentRead(ctx, sb, "nft list chain inet lee_sandbox output")
	if err != nil {
		return 0, false
	}
	return cliAllowPackets(out, spec)
}
