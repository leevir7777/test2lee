package sbx

import "net"

// A missing lsof result cannot distinguish an unused port from a failed
// lookup. Check that we can reserve all of our proxy endpoints at once.
// Only bind loopback, never accept a connection and release on every path.
// The actual launcher must independently check the new listeners' PIDs.
func idleEditPorts(p Ports) bool {
	for _, port := range []int{p.BrowserSocks, p.VMSocks, p.ClashAPI} {
		if port < 1024 || port > 65535 {
			return false
		}
		for _, ip := range []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback} {
			network := "tcp6"
			if ip.To4() != nil {
				network = "tcp4"
			}
			l, err := net.ListenTCP(network, &net.TCPAddr{IP: ip, Port: port})
			if err != nil {
				return false
			}
			defer l.Close()
		}
	}
	return true
}
