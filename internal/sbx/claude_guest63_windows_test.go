//go:build windows

package sbx

import (
	"net/netip"
	"testing"
)

func TestClaudeGuest63Listener(t *testing.T) {
	const host = "172.21.0.1"
	row := func(ip string, pid int) clientSocket {
		return clientSocket{pid: pid, local: netip.AddrPortFrom(netip.MustParseAddr(ip), 1234), state: tcpListening}
	}
	good, local := row(host, 33), row("127.0.0.1", 33)
	for _, tc := range []struct {
		rows []clientSocket
		want bool
	}{
		{nil, false}, {[]clientSocket{local}, false}, {[]clientSocket{local, good}, true},
		{[]clientSocket{good, row(host, 34)}, false}, {[]clientSocket{good, row("0.0.0.0", 33)}, false},
		{[]clientSocket{row("172.21.0.2", 33)}, false},
	} {
		if claudeGuestListenerOwned(tc.rows, host, 1234, 33) != tc.want {
			t.Fatal("wrong listener accepted or WSL address denied")
		}
	}
	if !claudeGuestListenerOwned([]clientSocket{local}, "127.0.0.1", 1234, 33) {
		t.Fatal("mirrored listener denied")
	}
}
