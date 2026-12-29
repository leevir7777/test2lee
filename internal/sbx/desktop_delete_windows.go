//go:build windows

package sbx

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"

	"github.com/leevir7777/Lee-sandbox/internal/claudeinject"
	"github.com/leevir7777/Lee-sandbox/internal/winprocess"
)

// Deletion owns the same per-sandbox operation lock as OpenClaudeDesktop.
// A running or unverified client can only veto deletion, never authorize a
// stop. In particular, do not rely on the restarting GUI's in-memory map or
// on the proxy being up, the selected installation, or an open window.
func (s *Service) guardDesktopDelete(ctx context.Context, id string) error {
	if err := waitClientJob(ctx, filepath.Join(claudeinject.DefaultManagedDir(s.Paths.BrowserDir(id)), "user-data")); err != nil {
		return err
	}
	return s.checkDesktopDelete(ctx, id, winprocess.ManagedDesktopCommands, probeProxyProcess)
}

func (s *Service) checkDesktopDelete(ctx context.Context, id string, scan func(context.Context, string) ([]winprocess.Command, error), probe func(int) proxyProcessProbe) error {
	refuse := func(active bool) error {
		msg := "无法确认此沙箱的 Claude Desktop 资料已停止使用，未执行删除。请保存工作、从系统托盘完全退出此沙箱的客户端后重试。"
		if active {
			msg = "此沙箱的 Claude Desktop 仍在运行或正在启动、退出，未执行删除。请保存工作并完全退出此沙箱的客户端后重试。"
		}
		if s.Prefs().Language == "en-US" {
			msg = "Cannot confirm that the Claude Desktop profile for this sandbox is idle. Deletion cancelled. Save your work, quit this instance from the system tray and try again."
			if active {
				msg = "Claude Desktop for this sandbox is running, starting or exiting. Deletion cancelled. Save your work, quit this instance completely and try again."
			}
		}
		return fmt.Errorf("%w: %s", ErrInvalid, msg)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	s.desktopMu.Lock()
	sess := s.desktops[id]
	busy := sess != nil && desktopStateActive(sess.State)
	s.desktopMu.Unlock()
	if busy {
		return refuse(true)
	}

	if !desktopProfileSafe(s.Paths, id) {
		return refuse(false)
	}
	profile := filepath.Join(claudeinject.DefaultManagedDir(s.Paths.BrowserDir(id)), "user-data")
	_, statErr := os.Lstat(profile)
	raw, err := s.Store.Setting(desktopStartKey(id))
	if err != nil || (statErr != nil && !os.IsNotExist(statErr)) {
		return refuse(false)
	}
	if os.IsNotExist(statErr) && raw == "" {
		return nil
	}

	// Receipts survive GUI and installation changes. A recycled PID is
	// unrelated; a liveness query failure does not prove an exit.
	var rec desktopStartRecord
	if raw != "" {
		if json.Unmarshal([]byte(raw), &rec) != nil || rec.Sandbox != id || rec.PID <= 0 || uint64(rec.PID) > math.MaxUint32 || rec.CreatedMS <= 0 {
			return refuse(false)
		}
		live := probe(rec.PID)
		if live.Exists && (!live.CreatedOK || live.CreatedAtMS == rec.CreatedMS) {
			if !live.CreatedOK || !live.ExeOK || !strings.EqualFold(filepath.Base(live.ExePath), "claude.exe") {
				return refuse(false)
			}
			// Even a valid receipt alone cannot specify which profile the
			// live image is using. Confirm the exact argument below.
		} else {
			rec.PID = 0
		}
	}
	rows, err := scan(ctx, profile)
	if err != nil || ctx.Err() != nil {
		return refuse(false)
	}
	for _, row := range rows {
		if !desktopDeleteProfileMatch(row.CommandLine, profile) {
			continue
		}
		// Renderer helpers can hold files after the main window exits.
		// A positive match is sufficient to block destruction even then.
		if row.ProcessId == 0 || !strings.EqualFold(filepath.Base(row.ExecutablePath), "claude.exe") {
			return refuse(false)
		}
		return refuse(true)
	}
	if rec.PID > 0 {
		return refuse(false)
	}
	return nil
}

// A noncanonical Chromium switch cannot authorize reuse, but an exact
// profile argument still blocks deletion, including on a renderer helper.
func desktopDeleteProfileMatch(line, profile string) bool {
	args := splitWindowsCommandLine(line)
	for i, arg := range args {
		name, value, eq := strings.Cut(arg, "=")
		switch strings.ToLower(name) {
		case "--user-data-dir", "-user-data-dir", "/user-data-dir":
			if !eq && i+1 < len(args) {
				value = args[i+1]
			}
			if sameBrowserProfilePath(value, profile) {
				return true
			}
		}
	}
	return false
}
