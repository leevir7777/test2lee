//go:build windows

package winprocess

import (
	"context"
	"errors"
	"math"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/StackExchange/wmi"
)

type Command struct {
	ProcessId      uint32
	ExecutablePath string
	CommandLine    string
}

var errIdentity = errors.New("cannot verify Windows process identity")

// WMI calls are synchronous and the client serializes them. Limit outstanding
// calls even after a timeout so a stalled provider cannot accumulate workers.
var wmiSlot = make(chan struct{}, 1)

func query[T Image | Command](parent context.Context, statement string) ([]T, error) {
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	select {
	case wmiSlot <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	done := make(chan []T, 1)
	go func() {
		defer func() { <-wmiSlot }()
		var rows []T
		if ctx.Err() == nil {
			// This client allocates the result slice to the WMI collection
			// Count. Reject short enumeration as well as explicit failures.
			if err := wmi.Query(statement, &rows); err != nil || len(rows) != cap(rows) {
				rows = nil
			}
		}
		done <- rows
	}()
	select {
	case rows := <-done:
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if rows == nil {
			return nil, errIdentity
		}
		return rows, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

const commandFields = "SELECT ProcessId, ExecutablePath, CommandLine FROM Win32_Process WHERE "

// ByPID queries only a PID supplied by an ownership check. Empty WMI fields
// (e.g. access denied) cannot establish ownership.
func ByPID(ctx context.Context, pid int) (Command, error) {
	if pid <= 0 || uint64(pid) > math.MaxUint32 {
		return Command{}, errIdentity
	}
	rows, err := query[Command](ctx, commandFields+"ProcessId="+strconv.Itoa(pid))
	if err != nil {
		return Command{}, err
	}
	if len(rows) != 1 || int(rows[0].ProcessId) != pid || !filepath.IsAbs(rows[0].ExecutablePath) || strings.TrimSpace(rows[0].CommandLine) == "" {
		return Command{}, errIdentity
	}
	return rows[0], nil
}

// ClaudeCommands excludes other installations at the provider. A Claude
// process with an unreadable path makes an absence assertion unsafe.
func ClaudeCommands(ctx context.Context, exe string) ([]Command, error) {
	if !strings.EqualFold(filepath.Base(exe), "claude.exe") {
		return nil, errIdentity
	}
	return byImage(ctx, exe)
}

// FingerprintCommands only queries a configured engine's full image path.
// Do not collect the arguments of other installed browsers.
func FingerprintCommands(ctx context.Context, exe string) ([]Command, error) {
	switch strings.ToLower(filepath.Base(exe)) {
	case "chrome.exe", "chrome.engine.exe":
		return byImage(ctx, exe)
	default:
		return nil, errIdentity
	}
}

func byImage(ctx context.Context, exe string) ([]Command, error) {
	if !filepath.IsAbs(exe) || strings.ContainsAny(exe, "\"\r\n\x00") {
		return nil, errIdentity
	}
	path := strings.ReplaceAll(exe, `\`, `\\`)
	name := filepath.Base(exe)
	rows, err := query[Command](ctx, commandFields+`Name="`+name+`" AND (ExecutablePath IS NULL OR ExecutablePath="`+path+`")`)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		if row.ProcessId == 0 || !strings.EqualFold(row.ExecutablePath, exe) || strings.TrimSpace(row.CommandLine) == "" {
			return nil, errIdentity
		}
	}
	return rows, nil
}

// ClaudeImages deliberately excludes command lines. Only the installer uses
// this wider name filter, to include Claude helper images as well.
func ClaudeImages(ctx context.Context) ([]Image, error) {
	rows, err := query[Image](ctx, "SELECT ProcessId, Name, ExecutablePath FROM Win32_Process WHERE Name LIKE 'claude%.exe'")
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		if row.ProcessId == 0 || !filepath.IsAbs(row.ExecutablePath) || !strings.EqualFold(row.Name, filepath.Base(row.ExecutablePath)) {
			return nil, errIdentity
		}
	}
	return rows, nil
}
