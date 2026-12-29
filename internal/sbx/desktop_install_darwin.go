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

// Universal ZIP from Anthropic, pinned independently of the Windows MSIX.
// Recheck the archive digest and the publisher on each version change.
const (
	macDesktopVersion     = "20.3155.1"
	macDesktopArchive     = "Claude-36341367c8cb1f07dc05a61b28902830e86018f4.zip"
	macDesktopURL         = "https://downloads.claude.ai/releases/darwin/universal/" + macDesktopVersion + "/" + macDesktopArchive
	macDesktopDigest      = "0b9b6cd05c500d56c5bb2ac48a2fdbd3e13206d7e8577eb3d49cef2da717bea4"
	macDesktopMaxZip      = 900 << 20
	macDesktopRequirement = `identifier "com.anthropic.claudefordesktop" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = "Q6L2SF6YDW"`
)

func macDesktopRoot(local string) string {
	return filepath.Join(local, "desktop-assets", "mac-"+macDesktopVersion)
}

func macDesktopStatus(stage string) DesktopStatus {
	local := filepath.Dir(stage)
	if stage == "" {
		p, e := DefaultPaths()
		if e != nil {
			return DesktopStatus{Issue: "inventory_unavailable"}
		}
		local = p.Local
	}
	return auditMacDesktop(context.Background(), macDesktopRoot(local))
}

func auditMacDesktop(parent context.Context, root string) DesktopStatus {
	ctx, cancel := context.WithTimeout(parent, 60*time.Second)
	defer cancel()
	st := DesktopStatus{StageRoot: root, Issue: "not_installed"}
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
	if exec.CommandContext(ctx, "/usr/bin/codesign", "--verify", "--deep", "--strict", app).Run() != nil ||
		exec.CommandContext(ctx, "/usr/bin/codesign", "--verify", "-R="+macDesktopRequirement, app).Run() != nil {
		return st
	}
	st.SignatureValid = true
	st.SignatureStatus = "valid"
	st.Issue = "version_mismatch"
	plist := filepath.Join(app, "Contents", "Info.plist")
	for k, expected := range map[string]string{"CFBundleShortVersionString": macDesktopVersion, "CFBundleExecutable": "Claude"} {
		out, e := exec.CommandContext(ctx, "/usr/bin/plutil", "-extract", k, "raw", "-o", "-", plist).Output()
		if e != nil || strings.TrimSpace(string(out)) != expected {
			return st
		}
	}
	st.Version, st.Ready, st.Issue, st.Exe = macDesktopVersion, true, "", exe
	return st
}

func verifyMacDesktopArchive(ctx context.Context, path string) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() || st.Size() <= 0 || st.Size() > macDesktopMaxZip {
		return errReleaseDigest
	}
	return (releaseAsset{digest: macDesktopDigest, size: st.Size()}).verify(ctx, path)
}

type boundedMacDownload struct{ http.RoundTripper }

func (c boundedMacDownload) RoundTrip(req *http.Request) (*http.Response, error) {
	r, e := c.RoundTripper.RoundTrip(req)
	if e != nil {
		return nil, e
	}
	if r.ContentLength > macDesktopMaxZip || r.ContentLength < 0 {
		r.Body.Close()
		return nil, errReleaseDigest
	}
	if r.StatusCode == http.StatusPartialContent {
		_, _, total, ok := downloadRange(r.Header.Get("Content-Range"))
		if !ok || total > macDesktopMaxZip {
			r.Body.Close()
			return nil, errReleaseDigest
		}
	}
	return r, nil
}

func downloadMacDesktop(ctx context.Context, client *http.Client, path string, log func(string)) error {
	c := *client
	if c.Transport == nil {
		c.Transport = http.DefaultTransport
	}
	c.Transport = boundedMacDownload{c.Transport}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if e := downloadFile(ctx, &c, macDesktopURL, path, log); e != nil {
		return fmt.Errorf("下载 Claude Desktop 失败：%w", safeTransferError(e))
	}
	return verifyMacDesktopArchive(ctx, path)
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
	if e != nil || !st.Mode().IsRegular() || st.Size() > macDesktopMaxZip {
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
	n, copyErr := io.Copy(out, &rootfsReader{ctx: ctx, r: io.LimitReader(in, macDesktopMaxZip+1)})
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
	if !auditMacDesktop(ctx, dir).packageReady() {
		return empty, errors.New("无法验证 Claude Desktop 版本或 Anthropic 签名，已取消安装")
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
		return nil, e
	}
	log("Claude Desktop " + macDesktopVersion + " 已就绪")
	return map[string]any{"desktop": st.publicDesktopStatus()}, nil
}
