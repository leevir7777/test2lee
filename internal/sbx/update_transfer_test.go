package sbx

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

func TestArtifactResumeAcrossProcesses(t *testing.T) {
	for _, mode := range []string{"resume", "ignored", "wrong range", "416", "corrupt prefix", "untrusted bytes", "shutdown"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			dst := filepath.Join(dir, "asset.zip")
			sum := sha256HexString("abcdef")
			part := updatePartial(dir, sum)
			prefix := "abc"
			if mode == "corrupt prefix" {
				prefix = "xxx"
			}
			if e := os.WriteFile(part, []byte(prefix), 0600); e != nil {
				t.Fatal(e)
			}
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := calls.Add(1)
				if n == 1 && r.Header.Get("Range") != "bytes=3-" {
					t.Error("bad range")
				}
				if n > 1 && r.Header.Get("Range") != "" {
					t.Error("failed to reset")
				}
				if n == 1 && mode != "ignored" {
					if mode == "416" {
						w.WriteHeader(416)
						return
					}
					span := "bytes 3-5/6"
					if mode == "wrong range" {
						span = "bytes 1-3/6"
					}
					w.Header().Set("Content-Range", span)
					w.WriteHeader(206)
					_, _ = w.Write([]byte("def"))
					return
				}
				_, _ = w.Write([]byte("abcdef"))
			}))
			defer srv.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if mode == "shutdown" {
				cancel()
			}
			if mode == "untrusted bytes" {
				sum = sha256HexString("bad")
				part2 := updatePartial(dir, sum)
				if e := os.Rename(part, part2); e != nil {
					t.Fatal(e)
				}
			}
			n, hash, err := downloadUpdateArtifact(ctx, srv.URL, dst, 6, sum)
			if mode == "shutdown" || mode == "untrusted bytes" {
				if err == nil {
					t.Fatal("failure not reported")
				}
				if mode == "shutdown" && (!errors.Is(err, context.Canceled) || !fileExists(part)) {
					t.Fatal("lost resume state")
				}
				if fileExists(dst) {
					t.Fatal("published failed download")
				}
				return
			}
			b, e := os.ReadFile(dst)
			if err != nil || n != 6 || hash != sum || e != nil || string(b) != "abcdef" || fileExists(part) {
				t.Fatalf("transfer failed: %v %v", err, e)
			}
		})
	}
}
