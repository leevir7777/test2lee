package sbx

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// Both the replacement and the rollback need a usable image. Keep a
// read-only handle to the exact verified tar throughout the operation.
// Readers (including WSL) can open it, writers and replacement cannot.
type rebuildWSLImage struct {
	path string
	file *os.File
	info os.FileInfo
}

func pinRebuildWSLImage(path string) (*rebuildWSLImage, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	switch strings.ToLower(filepath.Ext(path)) {
	case ".vhdx", ".part", ".tmp":
		return nil, errors.New("不能将虚拟磁盘或临时文件用于重建")
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, fmt.Errorf("无法只读锁定镜像：%w", err)
	}
	f := os.NewFile(uintptr(h), path)
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() == 0 {
		f.Close()
		return nil, errors.New("镜像不是有效的普通文件")
	}
	return &rebuildWSLImage{path: path, file: f, info: st}, nil
}

func (im *rebuildWSLImage) verifyPath(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	current, err := os.Stat(im.path)
	if err != nil || !os.SameFile(im.info, current) || current.Size() != im.info.Size() || !current.ModTime().Equal(im.info.ModTime()) {
		return errors.New("rootfs 镜像已变更或无法访问")
	}
	return nil
}

func (r *Runtime) prepareRebuildWSLImage(ctx context.Context, sb *Sandbox, log func(string)) (*rebuildWSLImage, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	path, err := r.Paths.Rootfs()
	if err != nil {
		return nil, fmt.Errorf("未找到本机镜像：%w", err)
	}
	source, err := pinRebuildWSLImage(path)
	if err != nil {
		return nil, err
	}
	// Validate the source before considering the normalized cache. A corrupt
	// gzip must never be replaced by an unrelated earlier successful import.
	plain, err := PrepareImportTar(ctx, r.Paths, source.path, log)
	if err != nil {
		source.file.Close()
		return nil, err
	}
	im := source
	if plain != source.path {
		source.file.Close()
		im, err = pinRebuildWSLImage(plain)
		if err != nil {
			return nil, err
		}
		// The cache file could have changed between normalization and pinning.
		dirty, sum, verifyErr := verifyRootfs(ctx, im.path, true)
		if verifyErr != nil || dirty || !strings.HasSuffix(filepath.Base(im.path), "-"+sum+".wsl.tar") {
			im.file.Close()
			if verifyErr != nil {
				return nil, verifyErr
			}
			return nil, errors.New("重打包的镜像无法通过复核")
		}
	}
	// A directory moved aside during rebuilding cannot also supply the
	// import file, even when the operator explicitly points to it.
	for _, dir := range []string{r.Paths.RuntimeDir(sb.ID), r.Paths.BrowserDir(sb.ID), filepath.Join(r.Paths.SSHAccessDir(), sb.ID)} {
		if wslWithin(dir, im.path) {
			im.file.Close()
			return nil, errors.New("请将镜像存放在待重建实例目录之外")
		}
	}
	return im, nil
}

func (r *Runtime) rebuildWSLReady(ctx context.Context, sb *Sandbox, registered bool, im *rebuildWSLImage) error {
	if err := im.verifyPath(ctx); err != nil {
		return err
	}
	// Normalization and workspace staging can both consume disk space.
	// Use the importable tar size, never the compressed download size.
	if err := r.checkRebuildWSLSpace(sb, registered, wslImportSpace(im.info.Size())); err != nil {
		return err
	}
	return ctx.Err()
}
