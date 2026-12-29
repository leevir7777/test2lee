//go:build windows

package sbx

import (
	"net/netip"
	"testing"
)

func TestLegacyBrowserConnection47(t *testing.T) {
	owner := browserLocaleOwner{BrowserPID: 41, WorkerPID: 42, Debug: 23451}
	debug := netip.MustParseAddrPort("127.0.0.1:23451")
	local := netip.MustParseAddrPort("127.0.0.1:23452")
	listen := clientSocket{pid: 41, local: debug, state: tcpListening}
	worker := clientSocket{pid: 42, local: local, peer: debug, state: tcpConnected}
	browser := clientSocket{pid: 41, local: debug, peer: local, state: tcpConnected}
	check := func(want bool, listeners []clientSocket, rows ...clientSocket) {
		t.Helper()
		if got := legacyBrowserSocketsMatch(owner, listeners, rows); got != want {
			t.Fatalf("socket match = %v, want %v", got, want)
		}
	}
	only := []clientSocket{listen}
	check(true, only, worker, browser)
	check(true, only, browser, worker)
	check(false, nil, worker, browser)
	check(false, []clientSocket{listen, listen}, worker, browser)
	bad := listen
	bad.local = netip.MustParseAddrPort("0.0.0.0:23451")
	check(false, []clientSocket{bad}, worker, browser)
	bad = listen
	bad.pid++
	check(false, []clientSocket{bad}, worker, browser)
	check(false, only, browser)
	check(false, only, worker)
	check(false, only, worker, worker, browser)
	check(false, only, worker, browser, browser)
	bad = browser
	bad.peer = netip.MustParseAddrPort("127.0.0.1:23453")
	check(false, only, worker, bad)
	bad = worker
	bad.state = tcpOpening
	check(false, only, bad, browser)
	bad = worker
	bad.udp = true
	check(false, only, bad, browser)
	if legacyBrowserConnection(owner) {
		t.Fatal("missing process birth times accepted")
	}
}
