package sbx

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/leevir7777/Lee-sandbox/internal/claudeinject"
)

const (
	desktopMSIXURL  = "https://downloads.claude.ai/releases/win32/x64/20.3155.1/Claude-36341367c8cb1f07dc05a61b28902830e86018f4.msix"
	desktopMSIXName = "Claude-" + claudeinject.OfficialMSIXVersion + "-x64.msix"

	// Same pinned desktop release, distinct official universal macOS ZIP.
	// 19.39161.7 is the release Code Sandbox Mac 1.3.2 pins (suite darwin-arm64
	// 19.39161.7-6ff0ae9e31af); hash/size/digest match the historical universal ZIP.
	macDesktopVersion = "19.39161.7"
	macDesktopArchive = "Claude-8886f361d995f1da5d3c7526d77094a0002371a4.zip"
	macDesktopURL     = "https://downloads.claude.ai/releases/darwin/universal/" + macDesktopVersion + "/" + macDesktopArchive
	macDesktopDigest  = "5265b8b87b72ee58b4412ead3fb6dcd438b27dece71f0cb2b9d71ce5fe4a866f"
	macDesktopBytes   = 441629485
)

type releaseAsset struct {
	digest, previousURL string
	size                int64
}

var errReleaseDigest = errors.New("下载文件大小或 SHA-256 与指定版本不匹配")

func releaseForURL(url string) (releaseAsset, bool) {
	switch url {
	case RootfsCDNLatest:
		return releaseAsset{rootfsReleaseSHA256, previousRootfsURL, 265030646}, true
	case BrowserEngineURL:
		return releaseAsset{browserReleaseSHA256, previousBrowserURL, 183985872}, true
	case desktopMSIXURL:
		return releaseAsset{digest: claudeinject.OfficialMSIXDigest, size: claudeinject.OfficialMSIXBytes}, true
	case macDesktopURL:
		return releaseAsset{digest: macDesktopDigest, size: macDesktopBytes}, true
	}
	return releaseAsset{}, false
}

func (a releaseAsset) fullSize(path string) bool {
	st, err := os.Lstat(path)
	return err == nil && st.Mode().IsRegular() && st.Size() == a.size
}

func (a releaseAsset) verify(ctx context.Context, path string) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() || st.Size() != a.size {
		return errReleaseDigest
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(st, opened) {
		return errReleaseDigest
	}
	h := sha256.New()
	if _, err := io.Copy(h, &rootfsReader{ctx: ctx, r: f}); err != nil {
		return err
	}
	if fmt.Sprintf("%x", h.Sum(nil)) != a.digest {
		return errReleaseDigest
	}
	return nil
}

// Seed only this release's private partial. Never overwrite or rename a legacy
// source or trust a previous server's validators. The final digest is required.
func (a releaseAsset) adoptPartial(ctx context.Context, target, partial string) {
	if a.previousURL == "" {
		return
	}
	if _, err := os.Lstat(partial); !os.IsNotExist(err) {
		return
	}
	previous := target
	if a.previousURL == previousRootfsURL {
		previous = filepath.Join(filepath.Dir(target), ".lee-"+rootfsSourceID(a.previousURL)+".tar.gz")
	}
	path := previous + "." + shortHash(a.previousURL) + ".partial"
	if previous != target && a.fullSize(previous) {
		path = previous
	}
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() <= 0 || st.Size() > a.size {
		return
	}
	src, err := os.Open(path)
	if err != nil {
		return
	}
	defer src.Close()
	dst, err := os.OpenFile(partial, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return
	}
	_ = os.Remove(partial + ".validator.part")
	_, copyErr := io.CopyN(dst, &rootfsReader{ctx: ctx, r: src}, st.Size())
	if err = dst.Close(); err != nil || copyErr != nil {
		_ = os.Remove(partial)
	}
}

func browserArchivePath(dir, url string) string {
	if url == BrowserEngineURL {
		return filepath.Join(dir, BrowserEngineZipName)
	}
	sum := sha256.Sum256([]byte(url))
	return filepath.Join(dir, fmt.Sprintf("%x-%s", sum[:12], BrowserEngineZipName))
}

func checkBrowserArchive(ctx context.Context, url, path string) error {
	if a, ok := releaseForURL(url); ok {
		if err := a.verify(ctx, path); err != nil {
			return err
		}
	}
	return checkZipHasExe(path)
}
