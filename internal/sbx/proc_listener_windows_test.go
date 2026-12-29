//go:build windows

package sbx

import (
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"
)

func TestListener23OwnerSelection(t *testing.T) {
	const port = 0x1234
	entry := func(ip string, port uint16, state, pid uint32) []byte {
		row := make([]byte, 24)
		binary.LittleEndian.PutUint32(row, state)
		copy(row[4:8], netip.MustParseAddr(ip).AsSlice())
		binary.BigEndian.PutUint16(row[8:10], port)
		binary.LittleEndian.PutUint32(row[20:], pid)
		return row
	}
	table := func(rows ...[]byte) []byte {
		raw := binary.LittleEndian.AppendUint32(nil, uint32(len(rows)))
		for _, row := range rows {
			raw = append(raw, row...)
		}
		return raw
	}
	loop := entry("127.0.0.1", port, tcpListening, 401)
	wsl := entry("172.18.0.1", port, tcpListening, 401)
	other := entry("192.0.2.42", port, tcpListening, 912)
	any4 := entry("0.0.0.0", port, tcpListening, 912)
	for _, tc := range []struct {
		name string
		raw  []byte
		want int
	}{
		{"exact", table(loop), 401},
		{"WSL before loopback", table(wsl, loop), 401},
		{"WSL after loopback", table(loop, wsl), 401},
		{"another process on a separate address", table(other, loop), 401},
		{"gateway alone", table(wsl), 0},
		{"another loopback", table(entry("127.0.0.2", port, tcpListening, 401)), 0},
		{"wildcard alone", table(any4), 0},
		{"overlapping wildcard", table(loop, any4), 0},
		{"conflicting owners", table(loop, entry("127.0.0.1", port, tcpListening, 912)), 0},
		{"unknown owner", table(entry("127.0.0.1", port, tcpListening, 0)), 0},
		{"established", table(entry("127.0.0.1", port, tcpConnected, 401)), 0},
		{"byte-swapped port", table(entry("127.0.0.1", 0x3412, tcpListening, 401)), 0},
		{"short header", []byte{1, 0, 0}, 0},
		{"missing row after match", table(loop, wsl)[:28], 0},
		{"empty", table(), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := loopbackOwnerPID(tc.raw, port); got != tc.want {
				t.Fatalf("got %d, want %d", got, tc.want)
			}
		})
	}
	for _, invalid := range []int{-1, 0, 65536, 65536 + port} {
		if loopbackOwnerPID(table(loop), invalid) != 0 || debugPortOwnerPID(invalid) != 0 {
			t.Fatal("invalid port accepted")
		}
	}
}

func TestListener23IPv6Scope(t *testing.T) {
	const port = 0x1234
	raw := make([]byte, 4+2*56)
	binary.LittleEndian.PutUint32(raw, 2)
	for i, host := range []string{"::1", "::"} {
		row := raw[4+i*56:]
		copy(row[:16], netip.MustParseAddr(host).AsSlice())
		binary.BigEndian.PutUint16(row[20:], port)
		binary.LittleEndian.PutUint32(row[48:], tcpListening)
		binary.LittleEndian.PutUint32(row[52:], uint32(i+1))
	}
	tab := ownerTable{ipv6: true}
	rows, err := tab.tcpListeners(raw, port)
	if err != nil || len(rows) != 2 || rows[0].pid != 1 || rows[0].local.Addr() != netip.IPv6Loopback() || rows[1].pid != 2 || !rows[1].local.Addr().IsUnspecified() {
		t.Fatal("missing IPv6 loopback or wildcard listener")
	}
	if _, err := tab.tcpListeners(raw[:len(raw)-1], port); err == nil {
		t.Fatal("truncated IPv6 table accepted")
	}
	if _, err := (ownerTable{udp: true}).tcpListeners(raw, port); err == nil {
		t.Fatal("UDP accepted")
	}
}

// Use ephemeral loopback listeners owned by this test process only. No
// external connection, child process, sandbox or fixed port is involved.
func TestListener23LocalOnly(t *testing.T) {
	for _, tc := range []struct{ network, host string }{
		{"tcp4", "127.0.0.1"},
		{"tcp4", "127.0.0.2"},
		{"tcp6", "::1"},
	} {
		t.Run(tc.network+"_"+tc.host, func(t *testing.T) {
			l, err := net.Listen(tc.network, net.JoinHostPort(tc.host, "0"))
			if err != nil {
				t.Fatal("cannot create temporary loopback socket")
			}
			defer l.Close()
			port := l.Addr().(*net.TCPAddr).Port
			addr := netip.MustParseAddr(tc.host)
			tab := ownerTable{ipv6: addr.Is6()}
			found := false
			for until := time.Now().Add(2 * time.Second); time.Now().Before(until) && !found; {
				raw, err := tab.read()
				if err != nil {
					t.Fatal("native table unavailable")
				}
				rows, err := tab.tcpListeners(raw, port)
				if err != nil {
					t.Fatal("native table malformed")
				}
				for _, row := range rows {
					if row.pid == os.Getpid() && row.local.Addr() == addr {
						found = true
					}
				}
				if !found {
					time.Sleep(15 * time.Millisecond)
				}
			}
			if !found {
				t.Fatal("test listener absent from native table")
			}
			if got := debugPortOwnerPID(port); (got == os.Getpid()) != (tc.host == "127.0.0.1") {
				t.Fatal("wrong debug endpoint attribution")
			}
			if err := l.Close(); err != nil {
				t.Fatal("listener close failed")
			}
			for until := time.Now().Add(2 * time.Second); time.Now().Before(until); {
				if debugPortOwnerPID(port) != os.Getpid() {
					return
				}
				time.Sleep(15 * time.Millisecond)
			}
			t.Fatal("stale listener owner")
		})
	}
}
