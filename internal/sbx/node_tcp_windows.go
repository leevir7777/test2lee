//go:build windows

package sbx

import (
	"net/netip"
	"net/url"
)

// Look only at the disposable child's live socket to this exact numeric
// node endpoint. Never resolve host names on the host for telemetry.
func (p *egressProcess) nodeSample(link string) func() bool {
	if p == nil || p.pid <= 0 {
		return nil
	}
	u, err := url.Parse(link)
	if err != nil {
		return nil
	}
	target, err := netip.ParseAddrPort(u.Host)
	if err != nil || target.Port() == 0 || !target.Addr().IsGlobalUnicast() || target.Addr().IsPrivate() {
		return nil
	}
	target = netip.AddrPortFrom(target.Addr().Unmap(), target.Port())
	return func() bool {
		if p.exited() {
			return false
		}
		table := ownerTable{ipv6: target.Addr().Is6()}
		buf, err := table.read()
		if err != nil {
			return false
		}
		sockets, err := table.parse(buf, map[int]int64{p.pid: 1})
		if err != nil || p.exited() {
			return false
		}
		for _, conn := range sockets {
			if conn.pid == p.pid && conn.state == tcpConnected && conn.peer == target && !conn.udp {
				return true
			}
		}
		return false
	}
}

func (p *egressProcess) exited() bool {
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}
