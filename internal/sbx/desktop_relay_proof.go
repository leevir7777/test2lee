package sbx

import (
	"path"
	"strconv"
	"strings"
)

func desktopEmbeddedHelper(main, helper string) bool {
	const exe = "/Contents/MacOS/Claude"
	if !path.IsAbs(main) || path.Clean(main) != main || !strings.HasSuffix(main, ".app"+exe) ||
		!path.IsAbs(helper) || path.Clean(helper) != helper {
		return false
	}
	return strings.HasPrefix(helper, strings.TrimSuffix(main, exe)+"/Contents/Frameworks/")
}

// A launch baseline is taken on the newly allocated tunnel before Serve.
// Nil always starts a fresh manual observation, including for an idle client.
type desktopRelayBaseline struct {
	relay    *desktopTunnel
	received int64
}

// The route epoch tracks the upstream proxy. The app's private tunnel
// can stop independently while the process and upstream both stay alive.
// Caller holds desktopMu.
func (sess *DesktopSession) relaySampleCurrent(pid int, started int64) bool {
	return sess != nil && sess.State == DesktopStateRunning && pid > 0 && started > 0 &&
		sess.PID == pid && sess.StartedMS == started &&
		sess.relay != nil && sess.relay.ctx != nil && sess.relay.ctx.Err() == nil
}

func (b *desktopRelayBaseline) begin(t *desktopTunnel) (int64, bool) {
	if t == nil || t.ctx == nil || t.ctx.Err() != nil {
		return 0, false
	}
	count := t.received.Load()
	if b == nil {
		return count, true
	}
	if b.relay != t || b.received < 0 || b.received > count {
		return 0, false
	}
	return b.received, true
}

// An inventory lookup can lack a live relay. A running ARM client must
// additionally match the exact loopback endpoint assigned to this launch.
func desktopRelayArgs(args []string, profile, endpoint string) bool {
	profileSeen, proxySeen := false, false
	for _, arg := range args {
		switch {
		case strings.HasPrefix(arg, "--type="):
			return false
		case strings.HasPrefix(arg, "--user-data-dir="):
			if profileSeen || arg != "--user-data-dir="+profile {
				return false
			}
			profileSeen = true
		case strings.HasPrefix(arg, "--proxy-server="):
			port, e := strconv.Atoi(strings.TrimPrefix(arg, "--proxy-server=http://127.0.0.1:"))
			if proxySeen || e != nil || port <= 0 || port > 65535 || arg != "--proxy-server=http://127.0.0.1:"+strconv.Itoa(port) {
				return false
			}
			if endpoint != "" && arg != "--proxy-server="+endpoint {
				return false
			}
			proxySeen = true
		}
	}
	return profileSeen && proxySeen
}
