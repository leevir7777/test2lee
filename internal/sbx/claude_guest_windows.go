//go:build windows

package sbx

import "net/netip"

func claudeGuestListener(host string, port int, owner trafficInstance) bool {
	tab := ownerTable{}
	raw, err := tab.read()
	if err != nil {
		return false
	}
	rows, err := tab.tcpListeners(raw, port)
	return err == nil && claudeGuestListenerOwned(rows, host, port, owner.PID) && owner.StartedMS > 0 && liveDesktopStartMS(owner.PID) == owner.StartedMS
}

func claudeGuestListenerOwned(rows []clientSocket, host string, port, pid int) bool {
	addr, err := netip.ParseAddr(host)
	if err != nil || !addr.Is4() || pid <= 0 || port < 1 || port > 65535 {
		return false
	}
	found := false
	for _, r := range rows {
		if r.udp || r.state != tcpListening || int(r.local.Port()) != port {
			continue
		}
		if r.local.Addr().IsUnspecified() {
			return false
		}
		if r.local.Addr() == addr {
			if r.pid != pid {
				return false
			}
			found = true
		}
	}
	return found
}
