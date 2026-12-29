package sbx

import (
	"io"
	"net"
	"os"
	"slices"
	"strconv"
	"testing"
	"time"
)

func TestGuestAddressSelection(t *testing.T) {
	for _, p := range []struct {
		name, ip string
		ok       bool
	}{
		{"vEthernet (WSL)", "172.20.0.1", true}, {"vEthernet (WSL (Hyper-V firewall))", "192.168.20.1", true},
		{"Ethernet", "192.168.20.1", false}, {"Wi-Fi", "10.1.2.3", false}, {"vEthernet (WSL)", "0.0.0.0", false}, {"vEthernet (WSL)", "203.0.113.19", false}, {"vEthernet (WSL)", "fe80::3", false}, {"vEthernet (WSL)", "169.254.1.2", false}, {"vEthernet (WSL) on LAN", "10.0.0.1", false},
	} {
		if wslAdapterIP(p.name, net.ParseIP(p.ip)) != p.ok {
			t.Fatalf("adapter scope: %s", p.name)
		}
	}
}
func verifyGuestScopeQA(t *testing.T, dir, kernel string, port int, sb *Sandbox) {
	t.Helper()
	if !guestBindingsCurrent(dir, kernel, port, sb) {
		t.Fatal("wrong guest binding")
	}
	hosts := guestBindAddresses()
	user, password := vmSocksCredential(sb)
	if len(user) == 0 || len(user) > 255 || len(password) == 0 || len(password) > 255 || password == sb.RootPassword {
		t.Fatal("independent temporary guest credential required")
	}
	for _, host := range hosts {
		c, e := net.DialTimeout("tcp4", net.JoinHostPort(host, strconv.Itoa(port)), 2*time.Second)
		if e != nil {
			t.Fatal("missing guest listener")
		}
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		_, e = c.Write([]byte{5, 1, 2})
		if e != nil {
			c.Close()
			t.Fatal("SOCKS write")
		}
		var response [2]byte
		_, e = io.ReadFull(c, response[:])
		if e != nil || response != [2]byte{5, 2} {
			c.Close()
			t.Fatal("missing SOCKS authentication")
		}
		// Finish the local login on our own test listener. Never send CONNECT.
		auth := append([]byte{1, byte(len(user))}, user...)
		auth = append(auth, byte(len(password)))
		auth = append(auth, password...)
		if _, e = c.Write(auth); e == nil {
			_, e = io.ReadFull(c, response[:])
		}
		c.Close()
		if e != nil || response != [2]byte{1, 0} {
			t.Fatal("temporary guest proxy did not accept its assigned credential")
		}
	}
	t.Logf("kernel=%s configured listeners=%d SOCKS authentication required and assigned credential accepted", kernel, len(hosts))
	if os.Getenv("LEE_QA_NAT_SCOPE") != "1" {
		return
	}
	if len(hosts) < 2 {
		t.Fatal("WSL NAT listener required for this test")
	}
	var seen []string
	for _, tab := range []ownerTable{{}, {ipv6: true}} {
		raw, err := tab.read()
		if err != nil {
			t.Fatal("listener check failed")
		}
		rows, err := tab.tcpListeners(raw, port)
		if err != nil {
			t.Fatal("invalid listener table")
		}
		for _, row := range rows {
			seen = append(seen, row.local.Addr().String())
		}
	}
	slices.Sort(hosts)
	slices.Sort(seen)
	if !slices.Equal(seen, hosts) {
		t.Fatal("unexpected guest socket binding or count", len(seen))
	}
	t.Logf("kernel=%s live TCP listener set equals loopback plus WSL only", kernel)
}
