//go:build windows

package winprocess

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWMIProcessSelf(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal("test executable unavailable")
	}
	row, err := ByPID(t.Context(), os.Getpid())
	if err != nil || !strings.EqualFold(row.ExecutablePath, exe) || !strings.Contains(strings.ToLower(row.CommandLine), strings.ToLower(filepath.Base(exe))) {
		t.Fatalf("could not identify own test process: %v", err)
	}
	rows, err := byImage(t.Context(), exe)
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range rows {
		if candidate == row {
			return
		}
	}
	t.Fatal("exact image query failed to return this test")
}

func TestWMIProcessInvalidScope(t *testing.T) {
	for _, pid := range []int{-1, 0} {
		if _, err := ByPID(t.Context(), pid); err == nil {
			t.Error("accepted invalid PID")
		}
	}
	for _, exe := range []string{`claude.exe`, `C:\Temp\other.exe`, `C:\bad"\claude.exe`} {
		if _, err := ClaudeCommands(t.Context(), exe); err == nil {
			t.Error("accepted invalid Desktop scope")
		}
		if _, err := FingerprintCommands(t.Context(), exe); err == nil {
			t.Error("accepted invalid browser scope")
		}
	}
}

func TestWMIProcessCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := ByPID(ctx, os.Getpid()); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled request did not fail closed")
	}
	wmiSlot <- struct{}{}
	defer func() { <-wmiSlot }()
	ctx, cancel = context.WithTimeout(t.Context(), 15*time.Millisecond)
	defer cancel()
	if _, err := ByPID(ctx, os.Getpid()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("timed-out query acquired busy slot")
	}
}

func TestWMIProcessNoResults(t *testing.T) {
	rows, err := byImage(t.Context(), filepath.Join(t.TempDir(), "测试 folder's", "winprocess.test.exe"))
	if err != nil || len(rows) != 0 {
		t.Fatalf("no results must remain distinct from provider failure: %v", err)
	}
}
