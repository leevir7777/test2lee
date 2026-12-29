package sbx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// A partial belongs to a verified artifact, not to a reusable URL. No query
// strings or credentials are written into the partial's name or metadata.
func updatePartial(dir, digest string) string {
	if !validSHA256Hex(digest) {
		return ""
	}
	return filepath.Join(dir, ".lee-"+strings.ToLower(digest)+".part")
}

func updateDownloadFile(ctx context.Context, url, dst string, expectedSize int64) (int64, string, error) {
	return downloadUpdateArtifact(ctx, url, dst, expectedSize, "")
}

func downloadUpdateArtifact(ctx context.Context, url, dst string, size int64, digest string) (int64, string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return 0, "", err
	}
	part := updatePartial(dir, digest)
	resume := part != "" && size > 0
	if !resume {
		part = dst + ".part"
		defer os.Remove(part)
	}
	max := size
	if max <= 0 {
		max = 1 << 30
	}
	client := newStrictHTTPClient(10 * time.Minute)
	defer client.CloseIdleConnections()
	var last error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return 0, "", ctx.Err()
			case <-time.After(time.Duration(attempt) * 250 * time.Millisecond):
			}
		}
		if e := ctx.Err(); e != nil {
			return 0, "", e
		}
		var offset int64
		st, e := os.Lstat(part)
		if e == nil {
			if !st.Mode().IsRegular() {
				return 0, "", errors.New("更新临时文件不是普通文件")
			}
			if resume && st.Size() <= size {
				offset = st.Size()
			} else if e = os.Remove(part); e != nil {
				return 0, "", e
			}
		} else if !os.IsNotExist(e) {
			return 0, "", e
		}
		if !resume || offset < size {
			retry, e := transferUpdateRange(ctx, client, url, part, offset, size, max)
			if e != nil {
				if ctx.Err() != nil {
					return 0, "", ctx.Err()
				}
				if !retry || !resume {
					return 0, "", e
				}
				last = e
				continue
			}
		}
		sum, n, e := hashFile(part)
		if e != nil {
			return 0, "", e
		}
		if size > 0 && n != size {
			_ = os.Remove(part)
			return 0, "", ErrDownloadLimitExceeded
		}
		if digest != "" && !strings.EqualFold(sum, digest) {
			_ = os.Remove(part)
			last = fmt.Errorf("%w: 更新包 SHA-256 不匹配", ErrReleaseUntrusted)
			if offset > 0 {
				continue
			}
			return 0, "", last
		}
		if e = ctx.Err(); e != nil {
			return 0, "", e
		}
		if e = os.Rename(part, dst); e != nil {
			return 0, "", e
		}
		return n, sum, nil
	}
	return 0, "", last
}

func transferUpdateRange(ctx context.Context, client *http.Client, url, part string, offset, size, max int64) (bool, error) {
	req, e := http.NewRequestWithContext(ctx, "GET", url, nil)
	if e != nil {
		return false, e
	}
	req.Header.Set("User-Agent", "LeeSandbox/"+BuildVersion)
	req.Header.Set("Accept-Encoding", "identity")
	if offset > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", offset))
	}
	res, e := client.Do(req)
	if e != nil {
		return true, e
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case http.StatusOK:
		offset = 0
	case http.StatusPartialContent:
		want := fmt.Sprintf("bytes %d-%d/%d", offset, size-1, size)
		if offset == 0 || size <= 0 || res.Header.Get("Content-Range") != want {
			_ = os.Remove(part)
			return offset > 0, errors.New("下载续传区间与已校验清单不一致")
		}
	case http.StatusRequestedRangeNotSatisfiable:
		_ = os.Remove(part)
		return offset > 0, errors.New("服务器拒绝续传区间")
	default:
		return res.StatusCode == 408 || res.StatusCode == 429 || res.StatusCode >= 500, fmt.Errorf("下载更新包失败：HTTP %d", res.StatusCode)
	}
	if res.ContentLength > max-offset {
		_ = os.Remove(part)
		return false, ErrDownloadLimitExceeded
	}
	flags := os.O_WRONLY | os.O_APPEND
	if offset == 0 {
		if e := os.Remove(part); e != nil && !os.IsNotExist(e) {
			return false, e
		}
		flags = os.O_WRONLY | os.O_CREATE | os.O_EXCL
	}
	f, e := os.OpenFile(part, flags, 0600)
	if e != nil {
		return false, e
	}
	n, copyErr := io.Copy(&overflowWriter{w: f, max: max - offset}, res.Body)
	closeErr := f.Close()
	if closeErr != nil {
		return false, closeErr
	}
	if errors.Is(copyErr, ErrDownloadLimitExceeded) {
		_ = os.Remove(part)
		return false, copyErr
	}
	if copyErr != nil {
		return true, copyErr
	}
	if size > 0 && n+offset != size {
		return true, fmt.Errorf("%w: 已收到 %d 字节，应为 %d", ErrDownloadLimitExceeded, n+offset, size)
	}
	return false, nil
}
