package sbx

import (
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

// A service runs in session 0. Both the desktop and the proxy must instead
// belong to the same interactive logon, including when that account has
// multiple sessions or the desktop has been restarted.
func cliServiceLogon(h windows.Handle) string {
	var token windows.Token
	if windows.OpenProcessToken(h, windows.TOKEN_QUERY, &token) != nil {
		return ""
	}
	defer token.Close()
	groups, err := token.GetTokenGroups()
	if err != nil {
		return ""
	}
	var logon string
	var interactive bool
	for _, group := range groups.AllGroups() {
		if group.Attributes&windows.SE_GROUP_ENABLED == 0 || group.Attributes&windows.SE_GROUP_USE_FOR_DENY_ONLY != 0 {
			continue
		}
		if group.Sid == nil || !group.Sid.IsValid() {
			return ""
		}
		if group.Sid.IsWellKnown(windows.WinInteractiveSid) {
			interactive = true
		}
		if group.Attributes&windows.SE_GROUP_LOGON_ID == windows.SE_GROUP_LOGON_ID {
			if logon != "" {
				return ""
			}
			logon = group.Sid.String()
		}
	}
	if !interactive || !strings.HasPrefix(logon, "S-1-5-5-") {
		return ""
	}
	return logon
}

func cliServiceTarget(binding cliNetworkBinding, peer cliPeerIdentity, g cliGrant) (cliInspectorAsset, bool) {
	if !cliAuthorizedCaller(binding, peer) || !cliInspectorScope(g) || g.inspect || peer.pid == uint32(g.process.PID) {
		return cliInspectorAsset{}, false
	}
	// Never grant unattended access to a downloaded host tool or an
	// override path, even if its binary happens to have the same hash.
	install := filepath.Dir(binding.Workbench)
	if !strings.EqualFold(filepath.Dir(g.program), filepath.Join(install, "runtime-assets")) {
		return cliInspectorAsset{}, false
	}
	return cliInspectorExpected(g.program, install, "")
}

func cliServiceProxyOwner(peer, proxy cliPeerIdentity, desktopLogon, proxyLogon string, g cliGrant) bool {
	created := windows.Filetime{HighDateTime: uint32(proxy.created >> 32), LowDateTime: uint32(proxy.created)}
	return !proxy.elevated && proxy.created != 0 && int(proxy.pid) == g.process.PID &&
		created.Nanoseconds()/int64(time.Millisecond) == g.process.StartedMS &&
		peer.sid == proxy.sid && peer.session == proxy.session && desktopLogon != "" && desktopLogon == proxyLogon &&
		strings.EqualFold(g.program, proxy.exe)
}

// A matching RFC 1918 prefix alone does not distinguish a WSL vSwitch
// from an overlapping Ethernet or VPN route. Check the interface Windows
// actually selects for the peer and its local address.
func cliServiceWSLRoute(g cliGrant) bool {
	guest, err := netip.ParseAddr(g.guest)
	if err != nil || !guest.Is4() || !cliWSLPeer(g.host, g.guest) {
		return false
	}
	var index uint32
	if windows.GetBestInterfaceEx(&windows.SockaddrInet4{Addr: guest.As4()}, &index) != nil || index == 0 {
		return false
	}
	nic, err := net.InterfaceByIndex(int(index))
	if err != nil || nic.Flags&net.FlagUp == 0 || nic.Flags&net.FlagLoopback != 0 ||
		!wslAdapterIP(nic.Name, net.ParseIP(g.host)) {
		return false
	}
	addrs, err := nic.Addrs()
	if err != nil {
		return false
	}
	for _, addr := range addrs {
		prefix, err := netip.ParsePrefix(addr.String())
		if err == nil && prefix.Addr().String() == g.host && prefix.Contains(guest) {
			return true
		}
	}
	return false
}

// Revalidate both live process objects at every authorization boundary.
// The pipe owner has already been authenticated and its image pinned for
// the transaction. Keep handles open across listener and digest checks.
func cliServiceGuard(binding cliNetworkBinding, peer cliPeerIdentity, g cliGrant) bool {
	asset, ok := cliServiceTarget(binding, peer, g)
	if !ok || !cliServiceWSLRoute(g) {
		return false
	}
	const access = windows.PROCESS_QUERY_LIMITED_INFORMATION | windows.SYNCHRONIZE
	desktop, err := windows.OpenProcess(access, false, peer.pid)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(desktop)
	actual, err := cliPeerIdentityOf(desktop)
	if err != nil || actual != peer {
		return false
	}
	proc, err := windows.OpenProcess(access, false, uint32(g.process.PID))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(proc)
	proxy, err := cliPeerIdentityOf(proc)
	if err != nil || !cliServiceProxyOwner(peer, proxy, cliServiceLogon(desktop), cliServiceLogon(proc), g) {
		return false
	}
	wb := cliPinWorkbench(binding)
	if wb == nil {
		return false
	}
	defer wb.Close()
	image := cliInspectorImage(proxy.exe, g.program, asset)
	if image == nil {
		return false
	}
	defer image.Close()
	// Lee's guest proxy owns both its authenticated WSL listener and
	// the loopback listener on the same port. A browser-only port, a
	// wildcard listener or a listener on another LAN is never eligible.
	return cliWSLBindingsOnly(g) && debugPortOwnerPID(g.port) == g.process.PID &&
		cliInspectorLive(proc) && cliInspectorLive(desktop)
}
