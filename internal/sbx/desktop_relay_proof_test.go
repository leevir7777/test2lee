package sbx

import (
	"context"
	"testing"
)

func TestDesktopTunnelBoundariesArmHelpers(t *testing.T) {
	const app = "/qa/desktop/Claude.app"
	const main = app + "/Contents/MacOS/Claude"
	const child = "/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper"
	if !desktopEmbeddedHelper(main, app+child) {
		t.Fatal("bundled helper not recognized")
	}
	for _, other := range []string{"", "/other/Claude.app" + child, main, app + "/Contents/Frameworks.old/file", app + "/Contents/Frameworks/../Other.app/MacOS/exe"} {
		if desktopEmbeddedHelper(main, other) {
			t.Fatal("unrelated application allowed")
		}
	}
}

func TestDesktopTunnelBoundariesArmStartAndIdle(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	relay := &desktopTunnel{ctx: ctx}
	relay.received.Store(14)
	relay.applicationReceived.Store(8)
	initial := &desktopRelayBaseline{relay: relay, received: relay.observedBytes()}
	relay.received.Add(37) // an independent updater
	if limaARMGuest && relay.observedBytes() != initial.received {
		t.Fatal("update traffic changed the app launch baseline")
	}
	want := int64(1234)
	if !limaARMGuest {
		want += 37
	}
	// Initial traffic may have ended before the first window exists.
	relay.received.Add(1234)
	relay.applicationReceived.Add(1234)
	start, ok := initial.begin(relay)
	if !ok || relay.observedBytes()-start != want {
		t.Fatal("lost launch traffic")
	}
	var fresh *desktopRelayBaseline
	start, ok = fresh.begin(relay)
	if !ok || relay.observedBytes()-start != 0 {
		t.Fatal("manual probe reused launch traffic")
	}
	other := &desktopTunnel{ctx: ctx}
	other.received.Store(8000)
	if _, ok := initial.begin(other); ok {
		t.Fatal("different relay")
	}
	relay.received.Store(12)
	relay.applicationReceived.Store(6)
	if _, ok := initial.begin(relay); ok {
		t.Fatal("counter went backwards")
	}
	cancel()
	if _, ok := fresh.begin(relay); ok {
		t.Fatal("closed relay")
	}
}

func TestDesktopTunnelBoundariesArmCachedRelay(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	session := &DesktopSession{State: DesktopStateRunning, PID: 12, StartedMS: 200, relay: &desktopTunnel{ctx: ctx}}
	if !session.relaySampleCurrent(12, 200) || session.relaySampleCurrent(13, 200) || session.relaySampleCurrent(12, 201) {
		t.Fatal("relay must belong to the sampled process")
	}
	cancel()
	if session.relaySampleCurrent(12, 200) {
		t.Fatal("cancelled relay retained proof while its app stayed alive")
	}
}

func TestDesktopTunnelBoundariesArmOwner(t *testing.T) {
	const profile = "/tmp/test/Owned"
	const ep = "http://127.0.0.1:27272"
	dir, proxy := "--user-data-dir="+profile, "--proxy-server="+ep
	if !desktopRelayArgs([]string{"Claude", dir, proxy}, profile, ep) {
		t.Fatal("matching assignment")
	}
	for _, args := range [][]string{
		{dir, proxy, proxy}, {dir, proxy, "--type=utility"}, {dir, "--proxy-server=http://127.0.0.1:27273"},
		{dir, proxy, dir}, {dir}, {dir + "B", proxy}, {proxy}, {dir, proxy + "0"},
	} {
		if desktopRelayArgs(args, profile, ep) {
			t.Fatal("unexpected assignment accepted")
		}
	}
}
