package sbx

import (
	"archive/zip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// ErrZipExtractedLimit is returned when the actual bytes written during
// extraction exceed the configured aggregate/per-file cap. It defends against
// a compressed bomb whose central-directory sizes were lied about.
var ErrZipExtractedLimit = errors.New("更新包实际解压大小超过安全上限")

// ErrZipDeclaredSizeMismatch is returned when the bytes actually extracted for
// an entry do not match its declared uncompressed size (including a declared
// zero size for a non-empty entry).
var ErrZipDeclaredSizeMismatch = errors.New("更新包实际内容与声明大小不一致")

// countingZipReader enforces both a per-file and an aggregate actual-byte
// budget while streaming. The aggregate counter is shared across entries.
type countingZipReader struct {
	r        io.Reader
	n        int64
	total    *int64
	fileMax  int64
	totalMax int64
}

func (c *countingZipReader) Read(p []byte) (int, error) {
	if c.n >= c.fileMax || *c.total >= c.totalMax {
		return 0, ErrZipExtractedLimit
	}
	n, err := c.r.Read(p)
	if n > 0 {
		c.n += int64(n)
		*c.total += int64(n)
		if c.n > c.fileMax || *c.total > c.totalMax {
			return n, ErrZipExtractedLimit
		}
	}
	return n, err
}

// F09: strict archive safety limits. A release package is a fixed, small set
// of application files; these limits reject pathological archives even when
// a hash happens to match.
const (
	maxReleaseZipEntries   = 100000
	maxReleaseUncompressed = 8 << 30 // 8 GiB total
	maxReleaseSingleFile   = 4 << 30 // 4 GiB per entry
)

// validateZipEntryName applies Windows-path safety checks beyond traversal:
// absolute paths, drive/volume, ADS streams, reserved device names, trailing
// dots/spaces and control characters. It returns a cleaned slash path.
func validateZipEntryName(name string) (string, error) {
	normalized := strings.ReplaceAll(name, "\\", "/")
	normalized = strings.TrimPrefix(normalized, "./")
	clean := filepath.ToSlash(filepath.Clean(normalized))
	if clean == "." || clean == "" {
		return "", nil
	}
	if filepath.IsAbs(filepath.FromSlash(clean)) || strings.HasPrefix(clean, "/") {
		return "", fmt.Errorf("更新包包含绝对路径：%s", name)
	}
	if vol := filepath.VolumeName(filepath.FromSlash(clean)); vol != "" {
		return "", fmt.Errorf("更新包包含盘符/卷路径：%s", name)
	}
	for _, part := range strings.Split(clean, "/") {
		if part == ".." {
			return "", fmt.Errorf("更新包包含路径越界：%s", name)
		}
		if part == "" {
			return "", fmt.Errorf("更新包包含重复分隔符：%s", name)
		}
		if strings.ContainsAny(part, ":") {
			return "", fmt.Errorf("更新包包含 Windows ADS/盘符别名：%s", name)
		}
		if strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") {
			return "", fmt.Errorf("更新包包含尾点/尾空格路径组件：%s", name)
		}
		for _, r := range part {
			if r < 0x20 {
				return "", fmt.Errorf("更新包包含控制字符路径：%s", name)
			}
		}
		base := part
		if dot := strings.IndexByte(base, '.'); dot >= 0 {
			base = base[:dot]
		}
		if reservedWindowsDeviceNames[strings.ToUpper(base)] {
			return "", fmt.Errorf("更新包使用保留设备名：%s", name)
		}
	}
	return clean, nil
}

// validateReleaseZip opens the archive and enforces entry count, total and
// per-file uncompressed size, unsafe names, special file modes and
// case-insensitive path collisions. It does not extract.
func validateReleaseZip(zipPath string) (int, int64, error) {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return 0, 0, fmt.Errorf("打开更新 ZIP 失败: %w", err)
	}
	defer zr.Close()
	if len(zr.File) > maxReleaseZipEntries {
		return 0, 0, fmt.Errorf("更新包文件数 %d 超过上限 %d", len(zr.File), maxReleaseZipEntries)
	}
	seen := map[string]string{}
	var total int64
	for _, f := range zr.File {
		rel, err := validateZipEntryName(f.Name)
		if err != nil {
			return 0, 0, err
		}
		if rel == "" {
			continue
		}
		mode := f.Mode()
		if mode&(os.ModeSymlink|os.ModeDevice|os.ModeNamedPipe|os.ModeSocket) != 0 {
			return 0, 0, fmt.Errorf("更新包不允许符号链接/设备/管道/socket：%s", f.Name)
		}
		if f.UncompressedSize64 > maxReleaseSingleFile {
			return 0, 0, fmt.Errorf("更新包单文件超过上限：%s", f.Name)
		}
		total += int64(f.UncompressedSize64)
		if total > maxReleaseUncompressed {
			return 0, 0, fmt.Errorf("更新包解压总量超过上限 %d 字节", maxReleaseUncompressed)
		}
		// Exact duplicates and case-only collisions are rejected because
		// Windows/macOS extraction would silently overwrite one entry.
		lower := strings.ToLower(rel)
		if prev, dup := seen[lower]; dup {
			return 0, 0, fmt.Errorf("更新包存在重复/大小写冲突路径：%s 与 %s", prev, rel)
		}
		seen[lower] = rel
	}
	return len(zr.File), total, nil
}

// verifyExtractedEntrySize compares the bytes actually streamed for an entry
// with its central-directory uncompressed size. A declared zero size for a
// non-empty entry is a lying header and is rejected.
func verifyExtractedEntrySize(name string, actual int64, declared uint64) error {
	if uint64(actual) != declared {
		return fmt.Errorf("%w: %s 实际 %d 字节，声明 %d 字节",
			ErrZipDeclaredSizeMismatch, name, actual, declared)
	}
	return nil
}

// extractReleaseZipStrict extracts a validated archive into an empty target.
// It refuses traversal and special entries and uses O_EXCL so an existing
// file cannot be overwritten.
func extractReleaseZipStrict(zipPath, target string) error {
	if _, _, err := validateReleaseZip(zipPath); err != nil {
		return err
	}
	return extractUpdateZip(zipPath, target)
}
