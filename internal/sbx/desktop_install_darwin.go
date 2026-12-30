package sbx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	macDesktopPublisher   = `anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] and certificate leaf[field.1.2.840.113635.100.6.1.13] and certificate leaf[subject.OU] = "Q6L2SF6YDW"`
	macDesktopRequirement = `identifier "com.anthropic.claudefordesktop" and ` + macDesktopPublisher
)

func macDesktopRoot(local string) string {
	return filepath.Join(local, "desktop-assets", "mac-"+macDesktopVersion)
}

func macDesktopStatus(parent context.Context, stage string) DesktopStatus {
	local := filepath.Dir(stage)
	if stage == "" {
		p, e := DefaultPaths()
		if e != nil {
			return DesktopStatus{Issue: "inventory_unavailable"}
		}
		local = p.Local
	}
	st := auditMacDesktop(parent, macDesktopRoot(local))
	if officialDesktopScope(parent) {
		return st
	}
	if limaARMGuest && macAuditMessage(st.Issue, false) != "" {
		return st
	}
	isolation := desktopIsolationCache.check(time.Now, func() macIsolationResult {
		return probeMacDesktopIsolationContext(parent)
	})
	if limaARMGuest && parent.Err() != nil {
		return interruptedMacAudit(st, parent.Err())
	}
	switch isolation {
	case macIsolationOK:
	case macIsolationDenied:
		st.Ready, st.Issue, st.Error = false, "isolation_unavailable", macDesktopIsolationMessage
	default:
		st.Ready, st.Issue, st.Error = false, "isolation_check_failed", macIsolationRetry
	}
	return st
}

func interruptedMacAudit(st DesktopStatus, err error) DesktopStatus {
	issue := "audit_failed"
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		issue = "audit_timeout"
	case errors.Is(err, context.Canceled):
		issue = "audit_cancelled"
	}
	return DesktopStatus{StageRoot: st.StageRoot, Installed: st.Installed, Issue: issue}
}

func auditMacDesktop(parent context.Context, root string) (st DesktopStatus) {
	ctx, cancel := context.WithTimeout(parent, 60*time.Second)
	defer cancel()
	st = DesktopStatus{StageRoot: root, Issue: "not_installed"}
	if limaARMGuest {
		// Never classify a killed codesign or plutil as a publisher,
		// version or signature mismatch. Drop any partial success too.
		defer func() {
			if err := ctx.Err(); err != nil {
				st = interruptedMacAudit(st, err)
			}
		}()
		if ctx.Err() != nil {
			return st
		}
	}
	app := filepath.Join(root, "Claude.app")
	exe := filepath.Join(app, "Contents", "MacOS", "Claude")
	if _, e := os.Lstat(app); os.IsNotExist(e) {
		return st
	}
	st.Installed = true
	st.Issue = "official_files"
	if !filepath.IsAbs(root) {
		return st
	}
	for _, p := range []string{filepath.Dir(root), root, app, filepath.Join(app, "Contents"), filepath.Dir(exe), exe, filepath.Join(app, "Contents", "Info.plist")} {
		info, e := os.Lstat(p)
		if e != nil || info.Mode()&os.ModeSymlink != 0 {
			return st
		}
		if p == exe && (!info.Mode().IsRegular() || info.Mode()&0111 == 0) {
			return st
		}
	}
	// The publisher requirement applies only to the outer app. Nested code
	// has separate identifiers and is verified recursively by the first pass.
	st.Issue = "signature_invalid"
	if err := exec.CommandContext(ctx, "/usr/bin/codesign", "--verify", "--deep", "--strict", app).Run(); err != nil {
		if macAuditToolUnavailable(err) {
			return interruptedMacAudit(st, err)
		}
		return st
	}
	st.Issue = "publisher_mismatch"
	if err := exec.CommandContext(ctx, "/usr/bin/codesign", "--verify", "-R="+macDesktopRequirement, app).Run(); err != nil {
		if macAuditToolUnavailable(err) {
			return interruptedMacAudit(st, err)
		}
		return st
	}
	st.SignatureValid = true
	st.SignatureStatus = "valid"
	st.Issue = "version_mismatch"
	plist := filepath.Join(app, "Contents", "Info.plist")
	for k, expected := range map[string]string{"CFBundleShortVersionString": macDesktopVersion, "CFBundleExecutable": "Claude"} {
		out, e := exec.CommandContext(ctx, "/usr/bin/plutil", "-extract", k, "raw", "-o", "-", plist).Output()
		if limaARMGuest && e != nil {
			return interruptedMacAudit(st, e)
		}
		if e != nil || strings.TrimSpace(string(out)) != expected {
			return st
		}
	}
	st.Version, st.Ready, st.Issue, st.Exe = macDesktopVersion, true, "", exe
	return st
}

func macAuditToolUnavailable(err error) bool {
	var exit *exec.ExitError
	return limaARMGuest && (!errors.As(err, &exit) || !exit.Exited())
}

func verifyMacDesktopArchive(ctx context.Context, path string) error {
	a, _ := releaseForURL(macDesktopURL)
	return a.verify(ctx, path)
}

func downloadMacDesktop(ctx context.Context, client *http.Client, path string, log func(string)) error {
	if e := downloadFile(ctx, client, macDesktopURL, path, log); e != nil {
		return fmt.Errorf("下载 Claude Desktop 失败：%w", safeTransferError(e))
	}
	return nil
}

// Extract a verified private snapshot. An offline original, the system app
// and any existing managed installation are never overwritten.
func importMacDesktop(ctx context.Context, source, root string) (DesktopStatus, error) {
	var empty DesktopStatus
	work, e := os.MkdirTemp(filepath.Dir(root), ".claude-mac-")
	if e != nil {
		return empty, errDesktopCache
	}
	defer os.RemoveAll(work)
	snapshot := filepath.Join(work, "package.zip")
	st, e := os.Lstat(source)
	if e != nil || !st.Mode().IsRegular() || st.Size() != macDesktopBytes {
		return empty, errReleaseDigest
	}
	in, e := os.Open(source)
	if e != nil {
		return empty, errDesktopCache
	}
	defer in.Close()
	opened, e := in.Stat()
	if e != nil || !os.SameFile(st, opened) {
		return empty, errDesktopCache
	}
	out, e := os.OpenFile(snapshot, os.O_EXCL|os.O_WRONLY|os.O_CREATE, 0600)
	if e != nil {
		return empty, errDesktopCache
	}
	n, copyErr := io.Copy(out, &rootfsReader{ctx: ctx, r: io.LimitReader(in, macDesktopBytes+1)})
	if out.Close() != nil || copyErr != nil || n != st.Size() {
		return empty, errDesktopCache
	}
	reportSetup(ctx, setupProgress{Phase: "verifying"})
	if e = verifyMacDesktopArchive(ctx, snapshot); e != nil {
		return empty, e
	}
	reportSetup(ctx, setupProgress{Phase: "installing"})
	dir := filepath.Join(work, "extracted")
	if exec.CommandContext(ctx, "/usr/bin/ditto", "-x", "-k", snapshot, dir).Run() != nil {
		return empty, errors.New("无法展开 Claude Desktop 官方安装包")
	}
	if st := auditMacDesktop(ctx, dir); !st.packageReady() {
		return st, errors.New("无法验证 Claude Desktop 版本或 Anthropic 签名，已取消安装")
	}
	if e = ctx.Err(); e != nil {
		return empty, e
	}
	if _, e = os.Lstat(root); !os.IsNotExist(e) {
		return empty, errDesktopInventoryChanged
	}
	if e = os.Rename(dir, root); e != nil {
		return empty, errDesktopCache
	}
	result := auditMacDesktop(ctx, root)
	if !result.packageReady() {
		return result, errDesktopInventoryChanged
	}
	return result, nil
}

func (s *Server) installMacDesktop(ctx context.Context, id string, log func(string)) (map[string]any, error) {
	if !officialDesktopScope(ctx) {
		switch macDesktopIsolation() {
		case macIsolationOK:
		case macIsolationDenied:
			return nil, errors.New(macDesktopIsolationMessage)
		default:
			return nil, errors.New(macIsolationRetry)
		}
	}
	if log == nil {
		log = func(string) {}
	}
	p := s.backend.SetupPaths()
	root := macDesktopRoot(p.Local)
	dir := filepath.Dir(root)
	if !filepath.IsAbs(p.Local) || os.MkdirAll(dir, 0700) != nil {
		return nil, errDesktopCache
	}
	if linked, e := isReparsePoint(dir); e != nil || linked {
		return nil, errDesktopCache
	}
	release, e := acquireFileLock(filepath.Join(dir, "mac-install.lock"), "desktop-install", "", "")
	if e != nil {
		return nil, e
	}
	defer release()
	if st := auditMacDesktop(ctx, root); st.packageReady() {
		log("已核验 Claude Desktop " + macDesktopVersion + "，直接复用")
		return map[string]any{"desktop": st.publicDesktopStatus()}, nil
	} else if limaARMGuest && macAuditMessage(st.Issue, false) != "" {
		return nil, errors.New(macAuditMessage(st.Issue, s.dialogEnglish()))
	} else if st.Installed {
		return nil, errDesktopInventoryChanged
	}
	if free, e := freeSpaceBytes(dir); e != nil || free < 3<<30 {
		return nil, errors.New("无法确认至少 3 GiB 可用磁盘空间")
	}
	source := filepath.Join(p.Local, macDesktopArchive)
	if _, e := os.Lstat(source); os.IsNotExist(e) {
		source = filepath.Join(dir, macDesktopArchive)
		if e = verifyMacDesktopArchive(ctx, source); e != nil {
			if !os.IsNotExist(e) && !errors.Is(e, errReleaseDigest) {
				return nil, errDesktopCache
			}
			client, cleanup, e := s.setupClient(ctx, id, log)
			if e != nil {
				return nil, e
			}
			defer cleanup()
			log("下载 Claude Desktop " + macDesktopVersion + " macOS 通用安装包")
			if e = downloadMacDesktop(ctx, client, source, log); e != nil {
				return nil, e
			}
		}
	} else if e != nil {
		return nil, errDesktopCache
	}
	st, e := importMacDesktop(ctx, source, root)
	if e != nil {
		if limaARMGuest && macAuditMessage(st.Issue, false) != "" {
			return nil, errors.New(macAuditMessage(st.Issue, s.dialogEnglish()))
		}
		return nil, e
	}
	log("Claude Desktop " + macDesktopVersion + " 已就绪")
	return map[string]any{"desktop": st.publicDesktopStatus()}, nil
}
