//go:build windows

package sbx

import (
	"net/netip"
	"os"
)

// Additional proof for an already authenticated older worker. Never connect
// to the debugging endpoint or inspect any browser content.
func legacyBrowserConnection(owner browserLocaleOwner) bool {
	if owner.BrowserPID <= 0 || owner.WorkerPID <= 0 || owner.BrowserPID == owner.WorkerPID ||
		owner.Debug < 1 || owner.Debug > 65535 || owner.BrowserCreated <= 0 || owner.WorkerCreated <= 0 {
		return false
	}
	session, ok := processSessionID(os.Getpid())
	if !ok || session == 0 {
		return false
	}
	owners := map[int]int64{owner.BrowserPID: owner.BrowserCreated, owner.WorkerPID: owner.WorkerCreated}
	for pid, born := range owners {
		if sid, ok := processSessionID(pid); !ok || sid != session || processCreationMS(pid) != born {
			return false
		}
	}
	// Require exactly one IPv4 loopback listener across both families.
	// Parse both sides of the TCP connection from one IPv4 table snapshot.
	v4, v6 := ownerTable{}, ownerTable{ipv6: true}
	raw6, err := v6.read()
	if err != nil {
		return false
	}
	if other, err := v6.tcpListeners(raw6, owner.Debug); err != nil || len(other) != 0 {
		return false
	}
	raw, err := v4.read()
	if err != nil {
		return false
	}
	listen, err := v4.tcpListeners(raw, owner.Debug)
	if err != nil {
		return false
	}
	rows, err := v4.parse(raw, owners)
	return err == nil && legacyBrowserSocketsMatch(owner, listen, rows) &&
		processCreationMS(owner.BrowserPID) == owner.BrowserCreated && processCreationMS(owner.WorkerPID) == owner.WorkerCreated
}

func legacyBrowserSocketsMatch(owner browserLocaleOwner, listeners, rows []clientSocket) bool {
	loop := netip.AddrFrom4([4]byte{127, 0, 0, 1})
	debug := netip.AddrPortFrom(loop, uint16(owner.Debug))
	if len(listeners) != 1 || listeners[0].pid != owner.BrowserPID || listeners[0].local != debug || listeners[0].state != tcpListening || listeners[0].udp {
		return false
	}
	var worker netip.AddrPort
	for _, row := range rows {
		if row.pid != owner.WorkerPID || row.udp || row.state != tcpConnected || row.peer != debug {
			continue
		}
		if worker.IsValid() || row.local.Addr() != loop || row.local.Port() == 0 || row.local == debug {
			return false
		}
		worker = row.local
	}
	if !worker.IsValid() {
		return false
	}
	n := 0
	for _, row := range rows {
		if row.pid == owner.BrowserPID && !row.udp && row.state == tcpConnected && row.local == debug && row.peer == worker {
			n++
		}
	}
	return n == 1
}
