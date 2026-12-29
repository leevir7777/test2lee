package sbx

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
)

// A listener unrelated to Lee must remain usable and leave no lease behind.
func TestProxyPortRejectsUDPOnlyConflict(t *testing.T) {
	candidate, err := freeProxyPort()
	if err != nil {
		t.Fatal(err)
	}
	u, err := net.ListenPacket("udp4", fmt.Sprintf("127.0.0.1:%d", candidate))
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	busy := u.LocalAddr().(*net.UDPAddr).Port
	tcp, err := net.Listen("tcp4", u.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	tcp.Close()
	orig := allocateFreePort
	calls := 0
	allocateFreePort = func() (int, error) {
		calls++
		if calls == 1 || calls == 2 {
			return busy, nil
		}
		return orig()
	}
	t.Cleanup(func() { allocateFreePort = orig })
	p := Paths{Local: t.TempDir()}
	got, err := p.EnsurePorts("sbx_udp_qa")
	if err != nil {
		t.Fatal(err)
	}
	if got.BrowserSocks == busy || got.VMSocks == busy {
		t.Fatal("UDP-only conflict was reserved for a proxy")
	}
	if _, err = os.Stat(filepath.Join(p.PortsDir(), fmt.Sprintf("%d.lock", busy))); !os.IsNotExist(err) {
		t.Fatal("reserved a lock for a rejected socket")
	}
	if again, err := p.EnsurePorts("sbx_udp_qa"); err != nil || again != got {
		t.Fatal("existing reservation changed")
	}
	if _, err := u.WriteTo([]byte("probe"), u.LocalAddr()); err != nil {
		t.Fatal("unrelated socket changed")
	}
	t.Log("two TCP-free UDP-busy candidates rejected, no stale lock, stable reservation and existing listener intact")
}

func TestProxyPortsBothProtocols(t *testing.T) {
	for i := 0; i < 128; i++ {
		port, err := freeProxyPort()
		if err != nil {
			t.Fatal(err)
		}
		addr := fmt.Sprintf("127.0.0.1:%d", port)
		l, err := net.Listen("tcp4", addr)
		if err != nil {
			t.Fatal(err)
		}
		u, err := net.ListenPacket("udp4", addr)
		l.Close()
		if err != nil {
			t.Fatal(err)
		}
		u.Close()
	}
	t.Log("128/128 selected sockets bound both TCP and UDP on loopback")
}

func TestProxyPortRejectsTCPOnlyConflict(t *testing.T) {
	candidate, err := freeProxyPort()
	if err != nil {
		t.Fatal(err)
	}
	addr := fmt.Sprintf("127.0.0.1:%d", candidate)
	tcp, err := net.Listen("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	// Simulate a candidate that became unavailable between allocation
	// and the final check, with UDP still free.
	udp, err := net.ListenPacket("udp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	udp.Close()
	for i := 0; i < 128; i++ {
		port, err := chooseProxyPort(func() (int, error) { return candidate, nil })
		if err != nil || port == candidate {
			t.Fatal("TCP-only conflict was accepted or no alternative returned", err)
		}
	}
	t.Log("128 TCP-only busy inputs rejected, existing listener preserved")
}
