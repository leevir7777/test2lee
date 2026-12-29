//go:build windows

package sbx

// An owner lookup returning PID zero can mean an unreadable table. Read both
// listener tables directly and reject ambiguous or invalid reservations.
func idleEditPorts(p Ports) bool {
	for _, tab := range []ownerTable{{}, {ipv6: true}} {
		raw, err := tab.read()
		if err != nil {
			return false
		}
		for _, port := range []int{p.BrowserSocks, p.VMSocks, p.ClashAPI} {
			if rows, err := tab.tcpListeners(raw, port); err != nil || len(rows) != 0 {
				return false
			}
		}
	}
	return true
}
