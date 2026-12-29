package sbx

import (
	"net"
	"testing"
)

func TestLimaIdleProxyReservations(t *testing.T) {
	bind := func(ip net.IP, port int) *net.TCPListener {
		t.Helper()
		l, err := net.ListenTCP("tcp", &net.TCPAddr{IP: ip, Port: port})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		return l
	}
	a := bind(net.IPv4(127, 0, 0, 1), 0)
	b := bind(net.IPv4(127, 0, 0, 1), 0)
	c := bind(net.IPv4(127, 0, 0, 1), 0)
	p := Ports{BrowserSocks: a.Addr().(*net.TCPAddr).Port, VMSocks: b.Addr().(*net.TCPAddr).Port, ClashAPI: c.Addr().(*net.TCPAddr).Port}
	a.Close()
	b.Close()
	if idleEditPorts(p) {
		t.Fatal("missed a live IPv4 listener")
	}
	c.Close()
	if !idleEditPorts(p) || !idleEditPorts(p) {
		t.Fatal("vacant reservations not released")
	}
	d := bind(net.IPv6loopback, p.BrowserSocks)
	if idleEditPorts(p) {
		t.Fatal("missed a live IPv6 listener")
	}
	d.Close()
	p.ClashAPI = p.BrowserSocks
	if idleEditPorts(p) || idleEditPorts(Ports{}) {
		t.Fatal("invalid reservations accepted")
	}
}
