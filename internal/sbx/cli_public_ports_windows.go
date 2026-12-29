package sbx

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"time"

	ole "github.com/go-ole/go-ole"
	"github.com/go-ole/go-ole/oleutil"
)

var errCLIPublicTarget = errors.New("无法唯一核实本次公用网络阻止规则及端口，已取消操作")
var errCLIPublicWrite = errors.New("未能核实公用网络规则的端口变更，请检查本次修复结果")

func cliUpdatePublicPorts(ctx context.Context, g cliGrant, id string, exclude bool) error {
	if ctx.Err() != nil || !isElevated() || g.inspect || !cliPublicValidID(id) || !cliInspectorLocalPath(g.program) {
		return errCLIPublicTarget
	}
	defer func() {
		cliCOMRecent.Lock()
		cliCOMRecent.until = time.Time{}
		cliCOMRecent.Unlock()
	}()
	return cliRuleApartment(ctx, func() error {
		return cliSetVerifiedPublicPorts(ctx, g, id, exclude, readCLIProgramRules, cliPublicBlockID)
	})
}

// WebView2 locks the main goroutine to an STA before main runs, including
// in the one-shot inspector. The firewall enumerator expects an MTA.
// Keep enumeration, selection, write, verification and Release together.
// Always join the worker, even on cancellation. Rollback must never race
// a setter still in flight, nor may a worker outlive its transaction.
func cliRuleApartment(ctx context.Context, work func() error) error {
	if ctx.Err() != nil {
		return errCLIPublicTarget
	}
	done := make(chan error, 1)
	go func() { done <- cliRuleMTA(ctx, work) }()
	return <-done
}

func cliRuleMTA(ctx context.Context, work func() error) (err error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer func() {
		if recover() != nil {
			err = errCLIPublicWrite
		}
	}()
	if e := ole.CoInitializeEx(0, ole.COINIT_MULTITHREADED); e != nil && cliOLECode(e) != 1 {
		return fmt.Errorf("%w（Windows 规则接口初始化失败 0x%08X）", errCLIPublicTarget, cliOLECode(e))
	}
	defer ole.CoUninitialize()
	if ctx.Err() != nil {
		return errCLIPublicTarget
	}
	return work()
}

// COM exposes a display name, not a WMI InstanceID. Correlate exactly one
// unrestricted TCP block by *all* of its selectors, not by that name.
// Unreadable selectors invalidate the enumeration.
func cliPublicCOMMatch(row *ole.IDispatch, g cliGrant, excluded bool) (match, read bool) {
	r, ok := cliCOMFields(row, g.program)
	if !ok || !r.enabled || !strings.EqualFold(r.app, g.program) || r.direction != 1 || r.protocol != 6 ||
		r.action != 0 || r.profile != 4 || r.local != "*" || r.remote != "*" || r.remotePorts != "*" ||
		r.service != "" || !r.allInterfaces || !strings.EqualFold(r.types, "All") ||
		(!excluded && g.prior == "" && r.ports != "*") || !g.matchesPublicPorts([]string{r.ports}, excluded) {
		return false, ok
	}
	for _, key := range []string{"LocalAppPackageId", "LocalUserOwner", "LocalUserAuthorizedList",
		"RemoteUserAuthorizedList", "RemoteMachineAuthorizedList", "IcmpTypesAndCodes"} {
		if value, valid := cliCOMText(row, key); !valid || value != "" {
			return false, valid
		}
	}
	for _, key := range []string{"SecureFlags", "EdgeTraversalOptions"} {
		if value := policyInt(row, key); value != 0 {
			return false, value > 0
		}
	}
	edge, e := oleutil.GetProperty(row, "EdgeTraversal")
	if e != nil {
		return false, false
	}
	defer edge.Clear()
	return edge.VT == ole.VT_BOOL && uint16(edge.Val) == 0, edge.VT == ole.VT_BOOL
}

func cliSetVerifiedPublicPorts(ctx context.Context, g cliGrant, id string, exclude bool,
	enumerate func(context.Context, func(*ole.IDispatch) bool) (int, bool),
	lookup func(context.Context, cliGrant, bool) string,
) error {
	if ctx.Err() != nil || !cliPublicValidID(id) || g.inspect || !cliInspectorLocalPath(g.program) ||
		g.port < 1024 || g.port > 65535 || lookup(ctx, g, !exclude) != id {
		return errCLIPublicTarget
	}
	var selected *ole.IDispatch
	defer func() {
		if selected != nil {
			selected.Release()
		}
	}()
	_, complete := enumerate(ctx, func(row *ole.IDispatch) bool {
		match, ok := cliPublicCOMMatch(row, g, !exclude)
		if !ok || !match {
			return ok
		}
		if selected != nil {
			return false
		}
		// The enumerator clears its VARIANT after each callback. Keep the
		// actual object alive in this apartment until verification completes.
		row.AddRef()
		selected = row
		return true
	})
	if !complete {
		return fmt.Errorf("%w（程序规则清单不完整或存在多个匹配项）", errCLIPublicTarget)
	}
	if selected == nil {
		return fmt.Errorf("%w（没有符合本次范围的程序规则）", errCLIPublicTarget)
	}
	if ctx.Err() != nil || lookup(ctx, g, !exclude) != id {
		return errCLIPublicTarget
	}
	if match, ok := cliPublicCOMMatch(selected, g, !exclude); !ok || !match || ctx.Err() != nil {
		return errCLIPublicTarget
	}
	ports := g.publicPorts(exclude)
	if ports == "" {
		return errCLIPublicTarget
	}
	v, err := oleutil.PutProperty(selected, "LocalPorts", ports)
	if v != nil {
		v.Clear()
	}
	// A COM error alone cannot establish whether the provider committed.
	// Always re-read both stores, even if the workbench disconnected.
	check, cancel := context.WithTimeout(context.WithoutCancel(ctx), 12*time.Second)
	defer cancel()
	current := lookup(check, g, exclude)
	match, ok := cliPublicCOMMatch(selected, g, exclude)
	if err != nil {
		return fmt.Errorf("%w（写入端口时 Windows 返回 0x%08X）", errCLIPublicWrite, cliOLECode(err))
	}
	if current != id || !ok || !match || check.Err() != nil {
		return errCLIPublicWrite
	}
	return nil
}
