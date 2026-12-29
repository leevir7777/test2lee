package sbx

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const rootfsPrefix = "lee-rootfs-"

var managedRootfsName = regexp.MustCompile(`^lee-rootfs-[a-f0-9]{24}-[a-f0-9]{64}\.tar$`)

func rootfsSourceID(rawURL string) string {
	sum := sha256.Sum256([]byte(rawURL + "\x00" + strings.TrimSpace(os.Getenv("LEE_SANDBOX_ROOTFS_SHA256"))))
	return hex.EncodeToString(sum[:12])
}

func rootfsGzip(name string) bool {
	name = strings.ToLower(name)
	return strings.HasSuffix(name, ".gz") || strings.HasSuffix(name, ".tgz")
}

// A candidate is not visible until the final rename. Keep interrupted
// downloads, unwrapping files and other sources out of the WSL import list.
func installedRootfs(dir string) (string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	var images []os.FileInfo
	url := envOr("LEE_SANDBOX_ROOTFS_URL", RootfsCDNLatest)
	prefix := rootfsPrefix + rootfsSourceID(url) + "-"
	previousPrefix := rootfsPrefix + rootfsSourceID(previousRootfsURL) + "-"
	pinned := strings.TrimSpace(os.Getenv("LEE_SANDBOX_ROOTFS_SHA256")) != ""
	customURL := strings.TrimSpace(os.Getenv("LEE_SANDBOX_ROOTFS_URL")) != ""
	for _, e := range entries {
		name := strings.ToLower(e.Name())
		if strings.HasPrefix(name, ".") || strings.HasPrefix(name, "lesbx-unwrap-") ||
			(!strings.HasSuffix(name, ".tar") && !strings.HasSuffix(name, ".tar.gz") && !strings.HasSuffix(name, ".tgz")) {
			continue
		}
		managed := managedRootfsName.MatchString(name)
		legacy := name == "code-sandbox-rootfs-linux-amd64.tar" || name == "code-sandbox-rootfs-linux-amd64.tar.gz"
		previous := url == RootfsCDNLatest && !customURL && strings.HasPrefix(name, previousPrefix)
		if (managed && !previous && !strings.HasPrefix(name, prefix)) || (!managed && (pinned || (customURL && legacy))) {
			continue
		}
		if st, err := e.Info(); err == nil && st.Mode().IsRegular() {
			images = append(images, st)
		}
	}
	sort.SliceStable(images, func(i, j int) bool { return images[i].ModTime().After(images[j].ModTime()) })
	for i, img := range images {
		path := filepath.Join(dir, img.Name())
		// The final choice is still validated by setup/import. Preserve the
		// ability to report a damaged file when no usable alternative exists.
		if i == len(images)-1 || rootfsLooksComplete(path) {
			return path, nil
		}
	}
	return "", os.ErrNotExist
}

type rootfsReader struct {
	ctx context.Context
	r   io.Reader
	pos int64
}

func (r *rootfsReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := r.r.Read(p)
	r.pos += int64(n)
	return n, err
}

type rootfsSeeker struct {
	*rootfsReader
	file *os.File
}

func (r rootfsSeeker) Seek(offset int64, whence int) (int64, error) {
	n, err := r.file.Seek(offset, whence)
	if err == nil {
		r.pos = n
	}
	return n, err
}

func nestedRootfs(h *tar.Header) bool {
	name := strings.TrimPrefix(h.Name, "./")
	return h.Typeflag == tar.TypeReg && !strings.Contains(name, "/") &&
		strings.HasSuffix(strings.ToLower(name), ".tar") && h.Size > 0
}

// archive/tar accepts a bare EOF on a record boundary. Require the two
// end-of-archive blocks, and consume all trailing padding so gzip checks its
// checksum even if the shell and passwd entries appeared early.
func inspectRootfsStream(ctx context.Context, src io.Reader, allowBundle bool) (repack bool, err error) {
	counter := &rootfsReader{ctx: ctx, r: src}
	var r io.Reader = counter
	if f, ok := src.(*os.File); ok {
		r = rootfsSeeker{counter, f}
	}
	tr := tar.NewReader(r)
	var shell, passwd, seen, bundle bool
	var minEnd int64
	for {
		h, err := tr.Next()
		if err == io.EOF {
			if counter.pos < minEnd {
				return false, io.ErrUnexpectedEOF
			}
			break
		}
		if err != nil {
			return false, err
		}
		if h.Size < 0 || h.Size > (1<<62)-counter.pos {
			return false, tar.ErrHeader
		}
		minEnd = counter.pos + (h.Size+511)/512*512 + 1024
		for key := range h.PAXRecords {
			if isXattrPAX(key) {
				repack = true
			}
		}
		repack = repack || len(h.Xattrs) != 0
		n := strings.TrimPrefix(strings.TrimPrefix(h.Name, "./"), "/")
		if h.Typeflag == tar.TypeDir || n == "" || strings.HasPrefix(n, "._") || n == "manifest.json" {
			continue
		}
		if !seen && allowBundle && nestedRootfs(h) {
			if _, err := inspectRootfsStream(ctx, tr, false); err != nil {
				return false, fmt.Errorf("内层 rootfs 损坏：%w", err)
			}
			bundle, repack = true, true
		}
		seen = true
		usable := (h.Typeflag == tar.TypeReg && h.Size > 0) ||
			((h.Typeflag == tar.TypeSymlink || h.Typeflag == tar.TypeLink) && h.Linkname != "")
		switch n {
		case "bin/sh", "usr/bin/sh":
			shell = shell || usable
		case "etc/passwd":
			passwd = usable
		}
	}
	buf := make([]byte, 32<<10)
	for {
		n, err := r.Read(buf)
		if len(bytes.Trim(buf[:n], "\x00")) > 0 {
			return false, errors.New("tar 结束标记后含有异常数据")
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return false, err
		}
	}
	if !bundle && !(shell && passwd) {
		return false, errors.New("rootfs 缺少 /bin/sh 或 /etc/passwd")
	}
	return repack, nil
}

// Lee's own downloaded images carry the hash of the verified, importable
// archive in their filename. This detects cache damage, not publisher identity.
func verifyRootfs(ctx context.Context, path string, digest bool) (repack bool, sum string, err error) {
	if err := ctx.Err(); err != nil {
		return false, "", err
	}
	f, err := os.Open(path)
	if err != nil {
		return false, "", err
	}
	defer f.Close()
	base := strings.ToLower(filepath.Base(path))
	managed := managedRootfsName.MatchString(base)
	h := sha256.New()
	var src io.Reader = f
	if digest || managed {
		src = io.TeeReader(src, h)
	}
	gz := rootfsGzip(path)
	if gz {
		zr, err := gzip.NewReader(src)
		if err != nil {
			return false, "", err
		}
		defer zr.Close()
		src = zr
	}
	repack, err = inspectRootfsStream(ctx, src, true)
	if err != nil {
		return false, "", err
	}
	if digest || managed {
		sum = hex.EncodeToString(h.Sum(nil))
	}
	if managed && !strings.HasSuffix(base, "-"+sum+".tar") {
		return false, "", errors.New("缓存的 rootfs 校验值不匹配")
	}
	return repack || gz, sum, nil
}

// Publish only a fully checked candidate. An interrupted conversion cannot
// overwrite a previous usable image or expose a half-written tar to WSL.
func publishRootfs(ctx context.Context, dir, prefix, suffix, source string, log func(string)) (string, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(dir, ".lesbx-rootfs-*.part")
	if err != nil {
		return "", err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := sanitizeTar(ctx, source, name, log); err != nil {
		return "", err
	}
	repack, digest, err := verifyRootfs(ctx, name, true)
	if err != nil {
		return "", err
	}
	if repack {
		return "", errors.New("重打包后的 rootfs 仍带扩展属性或嵌套归档")
	}
	dst := filepath.Join(dir, prefix+digest+suffix)
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := os.Rename(name, dst); err != nil {
		return "", err
	}
	return dst, nil
}

func ensureRootfs(ctx context.Context, p Paths, client *http.Client, log func(string)) error {
	if log == nil {
		log = func(string) {}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	path, err := p.Rootfs()
	if err == nil {
		if _, _, err = verifyRootfs(ctx, path, false); err == nil {
			log("rootfs 已就绪：" + path)
			return nil
		}
	}
	if strings.TrimSpace(os.Getenv("LEE_SANDBOX_ROOTFS")) != "" {
		return fmt.Errorf("环境变量指定的 rootfs 不可用：%w", err)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err := requireFreeSpace(p.RootfsDir(), 2600<<20, "rootfs 下载与解压"); err != nil {
		return err
	}
	url := envOr("LEE_SANDBOX_ROOTFS_URL", RootfsCDNLatest)
	source := rootfsSourceID(url)
	want := strings.TrimSpace(os.Getenv("LEE_SANDBOX_ROOTFS_SHA256"))
	if raw, err := hex.DecodeString(want); want != "" && (err != nil || len(raw) != sha256.Size) {
		return errors.New("LEE_SANDBOX_ROOTFS_SHA256 应为 64 位十六进制校验值")
	}
	gz := filepath.Join(p.RootfsDir(), ".lee-"+source+".tar.gz")
	if url == RootfsCDNLatest {
		if want != "" && !strings.EqualFold(want, rootfsReleaseSHA256) {
			return errors.New("指定的 SHA-256 与当前 Lee 镜像版本不匹配，请核对镜像来源")
		}
		want = rootfsReleaseSHA256
	}
	for attempt := 0; attempt < 2; attempt++ {
		if _, err := os.Stat(gz); os.IsNotExist(err) {
			log("正在下载 rootfs 镜像…")
			if err := downloadFile(ctx, client, url, gz, log); err != nil {
				return fmt.Errorf("下载 rootfs 失败：%w", err)
			}
		}
		reportSetup(ctx, setupProgress{Phase: "verifying"})
		log("正在校验 rootfs 镜像…")
		_, got, err := verifyRootfs(ctx, gz, want != "")
		if err == nil && want != "" && !strings.EqualFold(want, got) {
			err = errors.New("下载的 rootfs 与指定 SHA-256 不匹配")
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			if removeErr := os.Remove(gz); removeErr != nil {
				return errors.Join(err, removeErr)
			}
			if attempt == 0 {
				log("镜像校验失败，重新完整下载…")
				continue
			}
			return fmt.Errorf("下载的 rootfs 校验失败：%w", err)
		}
		reportSetup(ctx, setupProgress{Phase: "installing"})
		log("校验通过，正在重打包 rootfs…")
		dst, err := publishRootfs(ctx, p.RootfsDir(), rootfsPrefix+source+"-", ".tar", gz, log)
		if err != nil {
			return fmt.Errorf("重打包 rootfs 失败：%w", err)
		}
		_ = os.Remove(gz)
		log("rootfs 安装完成：" + dst)
		return nil
	}
	return errors.New("rootfs 下载失败")
}
