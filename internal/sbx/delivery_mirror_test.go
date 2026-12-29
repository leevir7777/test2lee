package sbx

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type mirrorTransport func(*http.Request) (*http.Response, error)

func (f mirrorTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestMirrorRejectsWrongDownload(t *testing.T) {
	for _, url := range []string{BrowserEngineURL, RootfsCDNLatest} {
		target := filepath.Join(t.TempDir(), "image")
		rootfs21Write(t, target, []byte("existing"))
		calls := 0
		client := &http.Client{Transport: mirrorTransport(func(r *http.Request) (*http.Response, error) {
			calls++
			if r.URL.String() != url {
				t.Fatal("source changed")
			}
			return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("bad")), ContentLength: 3}, nil
		})}
		if err := downloadFile(context.Background(), client, url, target, nil); !errors.Is(err, errReleaseDigest) {
			t.Fatal(err)
		}
		b, err := os.ReadFile(target)
		if err != nil || string(b) != "existing" || calls != 1 {
			t.Fatal("unverified release published or retried")
		}
	}
	a := releaseAsset{size: 3, digest: fmt.Sprintf("%x", sha256.Sum256([]byte("abc")))}
	path := filepath.Join(t.TempDir(), "asset")
	rootfs21Write(t, path, []byte("xyz"))
	if !errors.Is(a.verify(context.Background(), path), errReleaseDigest) {
		t.Fatal("same-size corruption accepted")
	}
}

func TestMirrorLegacyManagedRootfsAndCustomSource(t *testing.T) {
	p := rootfs21Paths(t)
	b := tarBytes()
	name := fmt.Sprintf("%s%s-%x.tar", rootfsPrefix, rootfsSourceID(previousRootfsURL), sha256.Sum256(b))
	rootfs21Write(t, filepath.Join(p.RootfsDir(), name), b)
	client := &http.Client{Transport: mirrorTransport(func(*http.Request) (*http.Response, error) { t.Fatal("unexpected network traffic"); return nil, nil })}
	if err := ensureRootfs(context.Background(), p, client, nil); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LEE_SANDBOX_ROOTFS_URL", "https://custom.invalid/test")
	if _, err := p.Rootfs(); !os.IsNotExist(err) {
		t.Fatal("custom source inherited default cache")
	}
	dir := t.TempDir()
	if browserArchivePath(dir, BrowserEngineURL) != filepath.Join(dir, BrowserEngineZipName) || browserArchivePath(dir, "https://custom.invalid/test") == browserArchivePath(dir, BrowserEngineURL) {
		t.Fatal("browser source binding")
	}
}

// Opt-in integration: seed from read-only local originals; fetch only the
// missing tail over HTTPS. All writes and the unpacked files live in TempDir.
func TestMirrorLiveUpgrade(t *testing.T) {
	if os.Getenv("LEE_TEST_MIRROR") != "1" {
		t.Skip("opt in with LEE_TEST_MIRROR=1 and local test archives")
	}
	p := rootfs21Paths(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	client := downloadClient()
	defer client.CloseIdleConnections()
	transport := client.Transport
	requests := 0
	requestURL := ""
	client.Transport = mirrorTransport(func(r *http.Request) (*http.Response, error) {
		requests++
		a, ok := releaseForURL(requestURL)
		if !ok || r.URL.String() != requestURL || r.Header.Get("Range") != fmt.Sprintf("bytes=%d-", a.size-65536) {
			t.Fatalf("unexpected request to %s, range %s", r.URL.Host, r.Header.Get("Range"))
		}
		resp, err := transport.RoundTrip(r)
		if err == nil && resp.StatusCode != 206 {
			resp.Body.Close()
			t.Fatalf("unexpected status %d", resp.StatusCode)
		}
		return resp, err
	})
	for _, url := range []string{BrowserEngineURL, RootfsCDNLatest} {
		requestURL = url
		a, _ := releaseForURL(url)
		src := os.Getenv("LEE_TEST_BROWSER_ZIP")
		target := browserArchivePath(p.Local, url)
		previous := target
		if url == RootfsCDNLatest {
			src = os.Getenv("LEE_TEST_ROOTFS_GZ")
			target = filepath.Join(p.RootfsDir(), ".lee-"+rootfsSourceID(url)+".tar.gz")
			previous = filepath.Join(p.RootfsDir(), ".lee-"+rootfsSourceID(a.previousURL)+".tar.gz")
		}
		f, err := os.Open(src)
		if err != nil {
			t.Fatal(err)
		}
		tmp, err := os.Create(previous + "." + shortHash(a.previousURL) + ".partial")
		if err != nil {
			f.Close()
			t.Fatal(err)
		}
		_, err = io.CopyN(tmp, f, a.size-65536)
		f.Close()
		tmp.Close()
		if err != nil {
			t.Fatal(err)
		}
		if err = downloadFile(ctx, client, url, target, nil); err != nil {
			t.Fatal(err)
		}
		if err = a.verify(ctx, target); err != nil {
			t.Fatal(err)
		}
		t.Logf("resumed %s, +65536 bytes, SHA-256 %s", url, a.digest)
		requestURL = ""
		if url == RootfsCDNLatest {
			if err = ensureRootfs(ctx, p, client, nil); err != nil {
				t.Fatal(err)
			}
			if err = ensureRootfs(ctx, p, client, nil); err != nil {
				t.Fatal(err)
			}
			path, err := p.Rootfs()
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("reused verified image %s", filepath.Base(path))
		} else {
			if err = checkBrowserArchive(ctx, url, target); err != nil {
				t.Fatal(err)
			}
			if err = installEngine(p, target, BrowserEngineVersion); err != nil {
				t.Fatal(err)
			}
			if _, err = FindEngine(p); err != nil {
				t.Fatal(err)
			}
			t.Log("installed independent browser and rediscovered local engine")
		}
	}
	if requests != 2 {
		t.Fatalf("requests=%d", requests)
	}
}
