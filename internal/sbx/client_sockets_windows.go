//go:build windows

package sbx

import (
	"encoding/binary"
	"errors"
	"golang.org/x/sys/windows"
	"net/netip"
	"unsafe"
)

// Local kernel tables only. These records are filtered by the application's
// PID set before decoding addresses, and never written to disk.
type clientSocket struct {
	pid         int
	local, peer netip.AddrPort
	udp         bool
	state       uint32
}
type ownerTable struct{ udp, ipv6 bool }

const (
	tcpListening = 2
	tcpOpening   = 3
	tcpConnected = 5
)

var helperIP = windows.NewLazySystemDLL("iphlpapi.dll")
var tcpOwnerAPI = helperIP.NewProc("GetExtendedTcpTable")
var udpOwnerAPI = helperIP.NewProc("GetExtendedUdpTable")

func (tab ownerTable) read() ([]byte, error) {
	fn, class := tcpOwnerAPI, uintptr(5) // TCP_TABLE_OWNER_PID_ALL
	if tab.udp {
		fn, class = udpOwnerAPI, 1
	} // UDP_TABLE_OWNER_PID
	family := uintptr(windows.AF_INET)
	if tab.ipv6 {
		family = windows.AF_INET6
	}
	if err := fn.Find(); err != nil {
		return nil, err
	}
	n := uint32(32768)
	for retry := 0; retry < 5; retry++ {
		if n < 4 || n > 16<<20 {
			return nil, errors.New("socket table size out of range")
		}
		raw := make([]byte, n)
		status, _, _ := fn.Call(uintptr(unsafe.Pointer(&raw[0])), uintptr(unsafe.Pointer(&n)), 0, family, class, 0)
		if status == uintptr(windows.ERROR_INSUFFICIENT_BUFFER) {
			continue
		}
		if status != 0 {
			return nil, windows.Errno(status)
		}
		if n > uint32(len(raw)) {
			return nil, errors.New("invalid socket table size")
		}
		return raw[:n], nil
	}
	return nil, errors.New("socket table changed during read")
}

// MIB_*ROW_OWNER_PID uses DWORD-aligned fields. Port words and address
// octets are in network order. Scope ids are irrelevant to loopback checks.
func (tab ownerTable) parse(raw []byte, owners map[int]int64) ([]clientSocket, error) {
	size := 24
	if tab.ipv6 {
		size = 56
	}
	if tab.udp {
		size = 12
		if tab.ipv6 {
			size = 28
		}
	}
	if len(raw) < 4 {
		return nil, errors.New("missing socket table header")
	}
	count := binary.LittleEndian.Uint32(raw)
	raw = raw[4:]
	if uint64(count) > uint64(len(raw)/size) {
		return nil, errors.New("short socket table")
	}
	addr := func(row []byte) netip.AddrPort {
		if tab.ipv6 {
			return netip.AddrPortFrom(netip.AddrFrom16([16]byte(row[:16])).Unmap(), binary.BigEndian.Uint16(row[20:22]))
		}
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte(row[:4])), binary.BigEndian.Uint16(row[4:6]))
	}
	var out []clientSocket
	for i := uint32(0); i < count; i++ {
		row := raw[:size]
		raw = raw[size:]
		id := int(binary.LittleEndian.Uint32(row[size-4:]))
		if owners[id] <= 0 {
			continue
		}
		x := clientSocket{pid: id, udp: tab.udp}
		switch {
		case tab.udp:
			x.local = addr(row)
		case tab.ipv6:
			x.local = addr(row)
			x.peer = addr(row[24:])
			x.state = binary.LittleEndian.Uint32(row[48:])
		default:
			x.local = addr(row[4:])
			x.peer = addr(row[12:])
			x.state = binary.LittleEndian.Uint32(row)
		}
		out = append(out, x)
	}
	return out, nil
}

func clientSockets(owners map[int]int64) ([]clientSocket, error) {
	var out []clientSocket
	for _, tab := range []ownerTable{{}, {ipv6: true}, {udp: true}, {udp: true, ipv6: true}} {
		raw, err := tab.read()
		if err != nil {
			return nil, err
		}
		rows, err := tab.parse(raw, owners)
		if err != nil {
			return nil, err
		}
		out = append(out, rows...)
	}
	valid := map[int]bool{}
	for pid, born := range owners {
		valid[pid] = born > 0 && processCreationMS(pid) == born
	}
	filtered := out[:0]
	for _, x := range out {
		if valid[x.pid] {
			filtered = append(filtered, x)
		}
	}
	return filtered, nil
}
