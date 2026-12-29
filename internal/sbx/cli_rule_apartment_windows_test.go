package sbx

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"testing"
	"time"

	ole "github.com/go-ole/go-ole"
	"github.com/go-ole/go-ole/oleutil"
	"golang.org/x/sys/windows"
)

// Execute the real port setter against a detached Windows object. It is
// never registered in a policy store. No COM pointer leaves this thread.
func detachedApartmentRoundTrip(ctx context.Context, owner uint32) error {
	if windows.GetCurrentThreadId() == owner {
		return errors.New("rule worker reused caller thread")
	}
	g := fixtureGrant67()
	r := policyObject("HNetCfg.FwRule")
	if r == nil {
		return errors.New("no detached firewall object")
	}
	defer r.Release()
	for _, f := range []struct {
		k string
		v any
	}{
		{"Name", "Lee detached STA fixture"}, {"ApplicationName", g.program},
		{"Protocol", 6}, {"Direction", 1}, {"Action", 0}, {"Profiles", 4},
		{"Enabled", true}, {"LocalPorts", "*"}, {"RemotePorts", "*"},
		{"LocalAddresses", "*"}, {"RemoteAddresses", "*"}, {"InterfaceTypes", "All"},
	} {
		v, err := oleutil.PutProperty(r, f.k, f.v)
		if v != nil {
			v.Clear()
		}
		if err != nil {
			return fmt.Errorf("detached %s: %w", f.k, err)
		}
	}
	read := func(ctx context.Context, grant cliGrant, excluded bool) string {
		ports, ok := cliCOMText(r, "LocalPorts")
		if !ok || ctx.Err() != nil || grant != g || !g.matchesPublicPorts([]string{ports}, excluded) {
			return ""
		}
		return detachedCLIPortID
	}
	for _, exclude := range []bool{true, false} {
		if err := cliSetVerifiedPublicPorts(ctx, g, detachedCLIPortID, exclude, detachedCLIPortRows(r), read); err != nil {
			return err
		}
		if read(ctx, g, exclude) != detachedCLIPortID {
			return errors.New("failed to verify detached range")
		}
	}
	return nil
}

func TestCLIInspectorDesktopApartment69(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	// The WebView2 package locks its startup thread to STA before main.
	if err := ole.CoInitializeEx(0, ole.COINIT_APARTMENTTHREADED); err != nil && cliOLECode(err) != 1 {
		t.Fatal(err)
	}
	defer ole.CoUninitialize()
	parent := windows.GetCurrentThreadId()
	if err := ole.CoInitializeEx(0, ole.COINIT_MULTITHREADED); cliOLECode(err) != 0x80010106 {
		if err == nil || cliOLECode(err) == 1 {
			ole.CoUninitialize()
		}
		t.Fatal("baseline did not reproduce RPC_E_CHANGED_MODE", err)
	}
	ctx := t.Context()
	if err := cliRuleApartment(ctx, func() error { return detachedApartmentRoundTrip(ctx, parent) }); err != nil {
		t.Fatal(err)
	}
	if parent != windows.GetCurrentThreadId() {
		t.Fatal("caller moved")
	}
	if err := ole.CoInitializeEx(0, ole.COINIT_APARTMENTTHREADED); cliOLECode(err) != 1 {
		t.Fatal("STA state not preserved", err)
	}
	ole.CoUninitialize()
}

func TestCLIInspectorApartmentJoin69(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	started, finish := make(chan struct{}), make(chan struct{})
	result := make(chan error, 1)
	go func() {
		result <- cliRuleApartment(ctx, func() error {
			close(started)
			<-finish
			return errCLIPublicWrite
		})
	}()
	select {
	case <-started:
	case e := <-result:
		t.Fatal("unexpected early return", e)
	case <-time.After(5 * time.Second):
		t.Fatal("worker never ran")
	}
	cancel()
	select {
	case <-result:
		t.Fatal("returned before the in-flight operation ended")
	case <-time.After(30 * time.Millisecond):
	}
	close(finish)
	if e := <-result; !errors.Is(e, errCLIPublicWrite) {
		t.Fatal(e)
	}
	if e := cliRuleApartment(ctx, func() error { return nil }); !errors.Is(e, errCLIPublicTarget) {
		t.Fatal("canceled request was run", e)
	}
	if e := cliRuleApartment(t.Context(), func() error { panic("simulated failure") }); !errors.Is(e, errCLIPublicWrite) {
		t.Fatal("panic did not fail closed", e)
	}
}
