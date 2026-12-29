package sbx

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Read-only integration check. Never discover, unpack, upgrade or write any
// file in the installed cache. The ordinary suite uses synthetic images only.
func TestRootfs21LocalImageReadOnly(t *testing.T) {
	if os.Getenv("LEE_SANDBOX_TEST_ROOTFS_READ_ONLY") != "1" {
		t.Skip("opt in with LEE_SANDBOX_TEST_ROOTFS_READ_ONLY=1")
	}
	root := os.Getenv("LOCALAPPDATA")
	if !filepath.IsAbs(root) {
		t.Skip("LOCALAPPDATA unavailable")
	}
	path := filepath.Join(root, "LeeSandbox", "rootfs", "amd64", "e3091e214ead-rootfs-linux-amd64.tar")
	st, err := os.Lstat(path)
	if os.IsNotExist(err) {
		t.Skip("designated local tar not installed")
	}
	if err != nil || !st.Mode().IsRegular() {
		t.Fatal("designated tar is not a regular file")
	}
	repack, digest, err := verifyRootfs(context.Background(), path, true)
	if err != nil {
		t.Fatalf("real tar failed verification: %v", err)
	}
	t.Logf("verified local tar read-only, bytes=%d, sha256_prefix=%s, repack=%t", st.Size(), digest[:12], repack)
}

func rootfs21Paths(t *testing.T) Paths {
	t.Helper()
	t.Setenv("LEE_SANDBOX_ROOTFS", "")
	t.Setenv("LEE_SANDBOX_ROOTFS_URL", "")
	t.Setenv("LEE_SANDBOX_ROOTFS_SHA256", "")
	p := Paths{Local: t.TempDir()}
	if err := os.MkdirAll(p.RootfsDir(), 0700); err != nil {
		t.Fatal(err)
	}
	return p
}

func rootfs21Write(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func rootfs21Gzip(t *testing.T, data []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	if _, err := z.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func rootfs21Bundle(t *testing.T, inner []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	if err := w.WriteHeader(&tar.Header{Name: "rootfs-linux-amd64.tar", Mode: 0644, Size: int64(len(inner))}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(inner); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestRootfs21VerifyWholeArchive(t *testing.T) {
	p := rootfs21Paths(t)
	plain := tarBytes()
	badHeader := bytes.Clone(plain)
	badHeader[len(plain)-1024] = 42
	badGzip := rootfs21Gzip(t, plain)
	badGzip[len(badGzip)-8] ^= 1
	for name, data := range map[string][]byte{
		"tail.tar":         plain[:len(plain)-512],
		"body.tar":         plain[:len(plain)-1400],
		"header.tar":       badHeader,
		"trailing.tar":     append(bytes.Clone(plain), 1),
		"crc.tar.gz":       badGzip,
		"nested.tar":       rootfs21Bundle(t, badHeader),
		"nested-again.tar": rootfs21Bundle(t, rootfs21Bundle(t, plain)),
	} {
		path := filepath.Join(p.RootfsDir(), name)
		rootfs21Write(t, path, data)
		if rootfsLooksComplete(path) || checkTar(path) == nil {
			t.Errorf("accepted damaged image %s", name)
		}
		if _, err := PrepareImportTar(context.Background(), p, path, nil); err == nil {
			t.Errorf("prepared damaged image %s", name)
		}
	}
	good := filepath.Join(p.RootfsDir(), "bundle.tar.gz")
	rootfs21Write(t, good, rootfs21Gzip(t, rootfs21Bundle(t, plain)))
	got, err := PrepareImportTar(context.Background(), p, good, nil)
	if err != nil || got == good || !rootfsLooksComplete(got) {
		t.Fatalf("valid bundle could not be normalized: %v", err)
	}
}

func TestRootfs21NormalizedIdentityAndRepair(t *testing.T) {
	p := rootfs21Paths(t)
	ctx := context.Background()
	source := filepath.Join(p.RootfsDir(), "image.tar.gz")
	v1 := tarBytes()
	v2 := bytes.Replace(v1, []byte("root:x:"), []byte("test:x:"), 1)
	rootfs21Write(t, source, rootfs21Gzip(t, v1))
	first, err := PrepareImportTar(ctx, p, source, nil)
	if err != nil || first == source {
		t.Fatalf("gzip must become a plain tar: %v", err)
	}
	rootfs21Write(t, source, rootfs21Gzip(t, v2))
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(source, old, old); err != nil {
		t.Fatal(err)
	}
	second, err := PrepareImportTar(ctx, p, source, nil)
	if err != nil || first == second {
		t.Fatalf("same name and older timestamp reused the wrong cache: %v", err)
	}
	rootfs21Write(t, second, v1) // intact headers but incorrect data
	fixed, err := PrepareImportTar(ctx, p, source, nil)
	if err != nil || fixed != second {
		t.Fatalf("failed to recover normalized cache: %v", err)
	}
	if data, err := os.ReadFile(fixed); err != nil || !bytes.Contains(data, []byte("test:x:")) {
		t.Fatal("wrong payload after cache repair")
	}
	rootfs21Write(t, source, []byte("bad"))
	if _, err := PrepareImportTar(ctx, p, source, nil); err == nil || !rootfsLooksComplete(fixed) {
		t.Fatal("damaged input was silently replaced with a cached image or destroyed it")
	}
}

func TestRootfs21HTTPRangeValidation(t *testing.T) {
	for _, tc := range []struct {
		name                         string
		status                       int
		rangeHeader, tag, body, want string
	}{
		{"resume", 206, "bytes 4-7/8", `"first"`, "efgh", "abcdefgh"},
		{"range-ignored", 200, "", `"new"`, "abcdefgh", "abcdefgh"},
		{"wrong-start", 206, "bytes 3-6/8", `"first"`, "efgh", ""},
		{"wrong-end", 206, "bytes 4-6/8", `"first"`, "efgh", ""},
		{"wrong-chunked-end", 206, "bytes 4-6/8", `"first"`, "efgh", ""},
		{"missing-range", 206, "", `"first"`, "efgh", ""},
		{"etag-changed", 206, "bytes 4-7/8", `"new"`, "efgh", ""},
		{"equal-length-416", 416, "bytes */4", `"first"`, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Range") != "bytes=4-" || r.Header.Get("If-Range") != `"first"` || r.Header.Get("Accept-Encoding") != "identity" {
					t.Error("missing bounded resume headers")
				}
				w.Header().Set("Content-Range", tc.rangeHeader)
				w.Header().Set("ETag", tc.tag)
				w.WriteHeader(tc.status)
				if tc.name == "wrong-chunked-end" {
					w.(http.Flusher).Flush()
				}
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			path := filepath.Join(t.TempDir(), "fixture.partial")
			rootfs21Write(t, path, []byte("abcd"))
			rootfs21Write(t, path+".validator.part", []byte(`"first"`))
			err := downloadOnce(context.Background(), srv.Client(), srv.URL, path, nil)
			data, readErr := os.ReadFile(path)
			if tc.want == "" {
				if err == nil || !os.IsNotExist(readErr) {
					t.Fatal("invalid range could still be published or resumed")
				}
			} else if err != nil || string(data) != tc.want {
				t.Fatalf("resume failed: %v", err)
			}
		})
	}
}

func TestRootfs21InterruptedTransferResumes(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"fixture"`)
		if calls.Add(1) == 1 {
			w.Header().Set("Content-Length", "8")
			_, _ = w.Write([]byte("abcd"))
			return
		}
		if r.Header.Get("If-Range") != `"fixture"` || r.Header.Get("Range") != "bytes=4-" {
			t.Error("resume did not use the preceding response validator")
		}
		w.Header().Set("Content-Range", "bytes 4-7/8")
		w.WriteHeader(206)
		_, _ = w.Write([]byte("efgh"))
	}))
	defer srv.Close()
	dst := filepath.Join(t.TempDir(), "candidate")
	if err := downloadFile(context.Background(), srv.Client(), srv.URL, dst, nil); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(dst); err != nil || string(data) != "abcdefgh" || calls.Load() != 2 {
		t.Fatal("resumed download did not produce the exact expected file")
	}
}

func TestRootfs21DownloadIntegrityAndSourceChange(t *testing.T) {
	p := rootfs21Paths(t)
	ctx := context.Background()
	gz := rootfs21Gzip(t, tarBytes())
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			_, _ = w.Write([]byte("broken"))
			return
		}
		_, _ = w.Write(gz)
	}))
	defer srv.Close()
	t.Setenv("LEE_SANDBOX_ROOTFS_URL", srv.URL+"/one")
	t.Setenv("LEE_SANDBOX_ROOTFS_SHA256", fmt.Sprintf("%x", sha256.Sum256(gz)))
	if err := ensureRootfs(ctx, p, srv.Client(), nil); err != nil || calls.Load() != 2 {
		t.Fatalf("corrupt transfer was not retried: %v", err)
	}
	first, err := p.Rootfs()
	if err != nil || !rootfsLooksComplete(first) {
		t.Fatal("verified image unavailable")
	}
	if err := ensureRootfs(ctx, p, srv.Client(), nil); err != nil || calls.Load() != 2 {
		t.Fatal("verified cache was not reused")
	}
	data, err := os.ReadFile(first)
	if err != nil {
		t.Fatal(err)
	}
	rootfs21Write(t, first, bytes.Replace(data, []byte("root:x:"), []byte("test:x:"), 1))
	if rootfsLooksComplete(first) {
		t.Fatal("checksum failed to detect payload damage")
	}
	if err := ensureRootfs(ctx, p, srv.Client(), nil); err != nil || calls.Load() != 3 || !rootfsLooksComplete(first) {
		t.Fatalf("failed to repair damaged local cache: %v", err)
	}
	t.Setenv("LEE_SANDBOX_ROOTFS_URL", srv.URL+"/two")
	if err := ensureRootfs(ctx, p, srv.Client(), nil); err != nil || calls.Load() != 4 {
		t.Fatalf("changed mirror reused unrelated bytes: %v", err)
	}
	second, err := p.Rootfs()
	if err != nil || second == first {
		t.Fatal("changed mirror did not acquire a separate image")
	}
	t.Setenv("LEE_SANDBOX_ROOTFS_SHA256", strings.Repeat("a", 64))
	if err := ensureRootfs(ctx, p, srv.Client(), nil); err == nil || !rootfsLooksComplete(first) || !rootfsLooksComplete(second) {
		t.Fatal("wrong digest accepted or an active image was overwritten")
	}
}

func TestRootfs21ExplicitAndCancelled(t *testing.T) {
	p := rootfs21Paths(t)
	bad := filepath.Join(p.RootfsDir(), "manual.tar")
	rootfs21Write(t, bad, []byte("manual fixture"))
	t.Setenv("LEE_SANDBOX_ROOTFS", bad)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("explicit or canceled operation attempted a network request")
		w.WriteHeader(400)
	}))
	defer srv.Close()
	t.Setenv("LEE_SANDBOX_ROOTFS_URL", srv.URL)
	if err := ensureRootfs(context.Background(), p, srv.Client(), nil); err == nil {
		t.Fatal("invalid explicit path was ignored")
	}
	if data, err := os.ReadFile(bad); err != nil || string(data) != "manual fixture" {
		t.Fatal("explicit source changed")
	}
	t.Setenv("LEE_SANDBOX_ROOTFS", "")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := ensureRootfs(ctx, p, srv.Client(), nil); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation not preserved")
	}
}

func TestRootfs21CandidateSelection(t *testing.T) {
	p := rootfs21Paths(t)
	dir := p.RootfsDir()
	valid := filepath.Join(dir, "z-ready.tar")
	rootfs21Write(t, valid, tarBytes())
	earlier := time.Now().Add(-time.Hour)
	if err := os.Chtimes(valid, earlier, earlier); err != nil {
		t.Fatal(err)
	}
	rootfs21Write(t, filepath.Join(dir, "a-corrupt.tar"), []byte("damaged"))
	rootfs21Write(t, filepath.Join(dir, ".lesbx-sanitize-fixture.tar"), tarBytes())
	rootfs21Write(t, filepath.Join(dir, "lesbx-unwrap-fixture.tar"), tarBytes())
	rootfs21Write(t, filepath.Join(dir, "pending.tar.partial"), tarBytes())
	if got, err := p.Rootfs(); err != nil || got != valid {
		t.Fatalf("wrong candidate selected: %v", err)
	}
	if _, err := ApplySetup(p, SetupRequest{Rootfs: filepath.Join(dir, "a-corrupt.tar")}); err == nil {
		t.Fatal("setup accepted a damaged file")
	}
}
