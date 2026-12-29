package sbx

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A09: strict download limits, redirect/HTTPS policy, installer-owned asset
// separation and honest production trust gating.

func TestA09ReadAllLimitedStrictDetectsNPlusOne(t *testing.T) {
	max := int64(10)
	exact, err := readAllLimitedStrict(strings.NewReader(strings.Repeat("a", 10)), max)
	if err != nil || len(exact) != 10 {
		t.Fatalf("exact limit should succeed: n=%d err=%v", len(exact), err)
	}
	_, err = readAllLimitedStrict(strings.NewReader(strings.Repeat("a", 11)), max)
	if !errors.Is(err, ErrDownloadLimitExceeded) {
		t.Fatalf("N+1 byte must fail, got %v", err)
	}
}

func TestA09OverflowWriterStreamsAndFails(t *testing.T) {
	var buf strings.Builder
	ow := &overflowWriter{w: &buf, max: 5}
	_, err := io.Copy(ow, strings.NewReader("abcdefghij"))
	if !errors.Is(err, ErrDownloadLimitExceeded) {
		t.Fatalf("streaming overflow must fail, got %v", err)
	}
	if buf.Len() > 5 {
		t.Fatalf("must not write beyond cap, wrote %d", buf.Len())
	}
}

func TestA09DownloadFileRejectsOversizeAndRemovesPartial(t *testing.T) {
	body := strings.Repeat("x", 2048)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "2048")
		_, _ = io.WriteString(w, body)
	}))
	defer srv.Close()

	dst := filepath.Join(t.TempDir(), "pkg.zip")
	_, _, err := updateDownloadFile(context.Background(), srv.URL, dst, 1024)
	if !errors.Is(err, ErrDownloadLimitExceeded) {
		t.Fatalf("declared-size overflow must fail, got %v", err)
	}
	if _, statErr := os.Stat(dst); !os.IsNotExist(statErr) {
		t.Fatalf("partial/final file must not be renamed into place, stat=%v", statErr)
	}
	if _, statErr := os.Stat(dst + ".part"); !os.IsNotExist(statErr) {
		t.Fatalf("temporary part file must be removed, stat=%v", statErr)
	}

	// Exact declared size succeeds and hashes.
	srvOK := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, body[:1024])
	}))
	defer srvOK.Close()
	dstOK := filepath.Join(t.TempDir(), "ok.zip")
	n, sum, err := updateDownloadFile(context.Background(), srvOK.URL, dstOK, 1024)
	if err != nil || n != 1024 || len(sum) != 64 {
		t.Fatalf("exact download: n=%d sum=%q err=%v", n, sum, err)
	}
}

func TestA09DiscoveryRejectsOversizeAndTruncation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, strings.Repeat("y", 2<<20+10))
	}))
	defer srv.Close()
	_, err := fetchHTTPBytes(context.Background(), srv.URL, 1<<20)
	if err == nil {
		t.Fatal("oversized discovery response must fail")
	}
	if !strings.Contains(err.Error(), "超过") && !errors.Is(err, ErrDownloadLimitExceeded) {
		t.Fatalf("error should indicate size limit, got %v", err)
	}
}

func TestA09RedirectPolicy(t *testing.T) {
	policy := defaultDownloadRedirectPolicy()
	cases := []struct {
		name    string
		url     string
		wantErr bool
	}{
		{"https", "https://feed.example/a", false},
		{"loopback http", "http://127.0.0.1:8080/a", false},
		{"non-loopback http", "http://feed.example/a", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, _ := http.NewRequest("GET", tc.url, nil)
			err := policy.check(req, nil)
			if tc.wantErr && !errors.Is(err, ErrInsecureRedirect) {
				t.Fatalf("want insecure redirect error, got %v", err)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}

	// Explicit operator opt-in for non-loopback plain HTTP.
	t.Setenv("LEE_SANDBOX_ALLOW_HTTP_FEED", "1")
	allowed := defaultDownloadRedirectPolicy()
	req, _ := http.NewRequest("GET", "http://feed.example/a", nil)
	if err := allowed.check(req, nil); err != nil {
		t.Fatalf("explicit opt-in should allow http: %v", err)
	}

	// Redirect cap.
	plain := defaultDownloadRedirectPolicy()
	req2, _ := http.NewRequest("GET", "https://feed.example/a", nil)
	via := make([]*http.Request, plain.maxRedirects)
	if err := plain.check(req2, via); !errors.Is(err, ErrTooManyRedirects) {
		t.Fatalf("redirect cap must error, got %v", err)
	}
}

func TestA09RedirectToInsecureBlockedByClient(t *testing.T) {
	// Loopback initial URL redirects to a non-loopback plain-HTTP host; the
	// strict client must refuse the hop.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://evil.example/payload", http.StatusFound)
	}))
	defer srv.Close()
	client := newStrictHTTPClient(0)
	_, err := client.Get(srv.URL)
	if err == nil {
		t.Fatal("redirect to non-HTTPS non-loopback must be blocked")
	}
	if !strings.Contains(err.Error(), "HTTPS") && !errors.Is(err, ErrInsecureRedirect) {
		t.Fatalf("expected insecure redirect rejection, got %v", err)
	}
}

func TestA09InstallerOwnedAssetsSeparated(t *testing.T) {
	dir := t.TempDir()
	mustWrite := func(name string) {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("payload-"+name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("app.exe")
	mustWrite("Uninstall.exe")
	mustWrite("Uninstall.dat")
	files := []updateManifestFile{{Path: "app.exe", SHA256: "x"}}

	if err := verifyManifestCoverage(dir, files); err != nil {
		t.Fatalf("NSIS-owned Uninstall assets should be allowed: %v", err)
	}

	// An arbitrary extra file is still rejected.
	mustWrite("extra-unexpected.dll")
	err := verifyManifestCoverage(dir, files)
	if err == nil || !errors.Is(err, ErrInstallerAssetRejected) {
		t.Fatalf("arbitrary extra file must be rejected, got %v", err)
	}

	// A nested Uninstall.exe is not an installer root asset and is rejected.
	nested := filepath.Join("subdir", "Uninstall.exe")
	mustWrite(nested)
	err = verifyManifestCoverage(dir, files)
	if err == nil {
		t.Fatal("nested Uninstall.exe must not be blanket-exempt")
	}
}

func TestA09ProductionTrustStatusHonest(t *testing.T) {
	oldProd := ProductionBuild
	oldKeys := TrustedReleaseKeysJSON
	defer func() { ProductionBuild = oldProd; TrustedReleaseKeysJSON = oldKeys }()

	// Dev build is never a production PASS.
	ProductionBuild = false
	TrustedReleaseKeysJSON = ""
	st := ProductionTrustStatus(false, "https://feed.example")
	if st.Status != "DEV" || st.Production {
		t.Fatalf("dev status wrong: %+v", st)
	}

	// Production missing keys -> BLOCKED.
	ProductionBuild = true
	st = ProductionTrustStatus(false, "https://feed.example")
	if st.Status != "BLOCKED" || st.KeysConfigured {
		t.Fatalf("missing keys must BLOCK, got %+v", st)
	}
	if err := requireProductionDiscovery("https://feed.example"); !errors.Is(err, ErrProductionTrustBlocked) {
		t.Fatalf("discovery must fail closed, got %v", err)
	}

	// Production missing feed -> BLOCKED even with keys.
	TrustedReleaseKeysJSON = `{"keys":[{"key_id":"k","public_key_hex":"aa"}]}`
	st = ProductionTrustStatus(true, "")
	if st.Status != "BLOCKED" || st.FeedConfigured {
		t.Fatalf("missing feed must BLOCK, got %+v", st)
	}

	// Both present -> PASS.
	st = ProductionTrustStatus(true, "https://feed.example")
	if st.Status != "PASS" {
		t.Fatalf("complete trust should PASS, got %+v", st)
	}
}

func TestA09CheckUpdateBlocksProductionWithoutKeys(t *testing.T) {
	s := newV030Service(t)
	oldProd := ProductionBuild
	oldKeys := TrustedReleaseKeysJSON
	ProductionBuild = true
	TrustedReleaseKeysJSON = ""
	defer func() { ProductionBuild = oldProd; TrustedReleaseKeysJSON = oldKeys }()

	info, err := s.CheckUpdate(context.Background())
	if err == nil || !errors.Is(err, ErrProductionTrustBlocked) {
		t.Fatalf("production check without keys must be blocked, got %v", err)
	}
	if !info.TrustBlocked || info.TrustStatus != "BLOCKED" {
		t.Fatalf("info must report BLOCKED honestly: %+v", info)
	}
}
