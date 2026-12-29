package sbx

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
)

// Parse the same byte stream that will be checked again in the guest.
// Reject link headers, duplicate session identifiers and truncated trailers.
func verifiedPackNames(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	limit := &io.LimitedReader{R: gz, N: 1 << 30}
	tr := tar.NewReader(limit)
	ids := map[string]bool{}
	var list []string
	for {
		h, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			return nil, e
		}
		name := strings.TrimPrefix(h.Name, "./")
		parts := strings.Split(name, "/")
		if h.Typeflag != tar.TypeReg || len(parts) != 2 || parts[0] == "" || parts[0] == "." || parts[0] == ".." || strings.ContainsAny(name, "\\\r\n\t\x00") || !strings.HasSuffix(parts[1], ".jsonl") || h.Size > 128<<20 || len(list) >= 10000 {
			return nil, fmt.Errorf("%w: 会话包目录、类型或大小不符合要求", ErrInvalid)
		}
		id := strings.TrimSuffix(parts[1], ".jsonl")
		if !safeSessionID(id) || id == "." || id == ".." || ids[id] {
			return nil, fmt.Errorf("%w: 会话 ID 无效或重复", ErrInvalid)
		}
		ids[id] = true
		list = append(list, name)
	}
	if _, e := io.Copy(io.Discard, limit); e != nil {
		return nil, e
	}
	if len(list) == 0 || limit.N == 0 {
		return nil, fmt.Errorf("%w: 空会话包或解压后超过限制", ErrInvalid)
	}
	return list, nil
}
func packReviewRevision(p SessionPack) string {
	b, _ := json.Marshal([]any{p.SandboxID, p.ID, p.SHA256, p.Entries})
	return fmt.Sprintf("%x", sha256.Sum256(b))
}
