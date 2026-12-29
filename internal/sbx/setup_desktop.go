package sbx

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"

	"github.com/leevir7777/Lee-sandbox/internal/claudeinject"
)

func (s *Server) downloadDesktop(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" {
		writeError(w, http.StatusBadRequest, "下载线路参数无效")
		return
	}
	id, ok := setupDownloadID(w, r)
	if !ok {
		return
	}
	s.stream(w, r, func(ctx context.Context, log func(string)) (map[string]any, error) {
		return s.installDesktop(ctx, id, log)
	})
}

func (s *Server) installDesktop(ctx context.Context, id string, log func(string)) (map[string]any, error) {
	unlock, err := lockInstall("desktop")
	if err != nil {
		return nil, err
	}
	defer unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	reportSetup(ctx, setupProgress{Phase: "verifying"})
	if runtime.GOOS == "darwin" {
		return s.installMacDesktop(ctx, id, log)
	}
	if st := ClaudeDesktopStatus(); st.packageReady() {
		log("已核验 Claude Desktop " + claudeinject.OfficialMSIXVersion + "，直接复用")
		return map[string]any{"desktop": st.publicDesktopStatus()}, nil
	}

	p := s.backend.SetupPaths()
	dir := filepath.Join(p.Local, "desktop-assets")
	if !filepath.IsAbs(p.Local) || os.MkdirAll(dir, 0700) != nil {
		return nil, errDesktopCache
	}
	if linked, err := isReparsePoint(dir); err != nil || linked {
		return nil, errDesktopCache
	}
	// Independent workbenches sharing a data root must never write the
	// same partial file. The importer also checks the publication target.
	release, err := acquireFileLock(filepath.Join(dir, "install.lock"), "desktop-install", "", "")
	if errors.Is(err, ErrSandboxOpBusy) {
		return nil, errors.New("其他进程正在安装 Claude Desktop，请稍后重试")
	}
	if err != nil {
		return nil, errDesktopCache
	}
	defer release()

	source, err := s.desktopPackageSource(ctx, p, id, log)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	reportSetup(ctx, setupProgress{Phase: "installing"})
	log("正在核验 Anthropic 签名和文件清单，并安装到 Lee Sandbox 的独立目录…")
	// The importer rechecks the pinned digest and signature on a locked
	// file handle, including when the source is a user-provided offline copy.
	if _, err := claudeinject.ImportManagedMSIX(source); err != nil {
		return nil, err
	}
	st := ClaudeDesktopStatus()
	if !st.packageReady() {
		return nil, errors.New("安装后未能确认 Claude Desktop 固定版本已就绪，请重新检测")
	}
	log("Claude Desktop " + claudeinject.OfficialMSIXVersion + " 已就绪")
	return map[string]any{"desktop": st.publicDesktopStatus()}, nil
}

var errDesktopCache = errors.New("无法读写 Claude Desktop 安装包缓存，请检查目录权限和磁盘空间")

func (s *Server) desktopPackageSource(ctx context.Context, p Paths, id string, log func(string)) (string, error) {
	// Never modify the offline original. A bad offline file is an explicit
	// failure, not consent to silently switch to a network download.
	offline := filepath.Join(p.Local, desktopMSIXName)
	cache := filepath.Join(p.Local, "desktop-assets", desktopMSIXName)
	asset, _ := releaseForURL(desktopMSIXURL)
	var source string
	if _, err := os.Lstat(offline); err == nil {
		log("检测到数据目录中的离线安装包 " + desktopMSIXName)
		source = offline
	} else if !os.IsNotExist(err) {
		return "", errors.New("无法读取数据目录中的离线安装包 " + desktopMSIXName)
	} else if err := asset.verify(ctx, cache); err == nil {
		log("复用已校验的 Claude Desktop 安装包缓存")
		source = cache
	} else if !errors.Is(err, errReleaseDigest) && !os.IsNotExist(err) {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", errDesktopCache
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	// The verified app payload is 820,355,446 bytes. Allow room for
	// filesystem overhead and check again at extraction in ImportManagedMSIX.
	need := uint64(850 << 20)
	if source == "" {
		need += claudeinject.OfficialMSIXBytes
	}
	free, err := freeSpaceBytes(p.Local)
	if err != nil {
		return "", errDesktopCache
	}
	if free < need {
		return "", fmt.Errorf("磁盘空间不足，Claude Desktop 需要约 %s，当前可用 %s", humanBytes(int64(need)), humanBytes(int64(free)))
	}
	if source != "" {
		return source, nil
	}
	client, closeClient, err := s.setupClient(ctx, id, log)
	if err != nil {
		return "", err
	}
	defer closeClient()
	log("下载 Claude Desktop " + claudeinject.OfficialMSIXVersion + " x64 官方安装包")
	if err := downloadFile(ctx, client, desktopMSIXURL, cache, log); err != nil {
		return "", fmt.Errorf("下载 Claude Desktop 失败：%w", safeTransferError(err))
	}
	return cache, nil
}
