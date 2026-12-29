package sbx

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// A09: download transport limits, redirect/HTTPS policy, installer-owned
// assets and honest production-trust gating.

var (
	// ErrDownloadLimitExceeded means the response body contained more bytes
	// than the declared/capacity limit (the N+1 byte was observed).
	ErrDownloadLimitExceeded = errors.New("下载内容超过允许的大小限制")
	// ErrInsecureRedirect means a redirect left HTTPS for a non-loopback,
	// non-explicitly-allowed plain-HTTP endpoint.
	ErrInsecureRedirect = errors.New("更新下载重定向到非 HTTPS 地址，已拒绝")
	// ErrTooManyRedirects means the redirect chain exceeded the cap.
	ErrTooManyRedirects = errors.New("更新下载重定向次数过多")
	// ErrInstallerAssetRejected means an extra file is neither payload-listed
	// nor a known NSIS/installer-owned artifact.
	ErrInstallerAssetRejected = errors.New("候选目录包含未授权的额外文件")
	// ErrProductionTrustBlocked means a production build lacks the embedded
	// trusted release keys or a configured signed feed; it must not report a
	// fake PASS.
	ErrProductionTrustBlocked = errors.New("生产构建缺少可信发布密钥或签名 feed，发布信任检查被阻断")
)

// readAllLimitedStrict reads at most max bytes and fails if a (max+1)-th byte
// exists. io.LimitReader alone silently truncates the oversize body; callers
// could then hash a truncated release and treat it as the full artifact.
func readAllLimitedStrict(r io.Reader, max int64) ([]byte, error) {
	if max < 0 {
		return nil, fmt.Errorf("invalid limit %d", max)
	}
	b, err := io.ReadAll(io.LimitReader(r, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("%w: limit=%d", ErrDownloadLimitExceeded, max)
	}
	return b, nil
}

// overflowWriter fails the copy as soon as more than max bytes are written,
// so a streaming download cannot silently truncate at the cap and then be
// renamed into place.
type overflowWriter struct {
	w   io.Writer
	n   int64
	max int64
}

func (o *overflowWriter) Write(p []byte) (int, error) {
	if o.max > 0 && o.n+int64(len(p)) > o.max {
		return 0, fmt.Errorf("%w: limit=%d", ErrDownloadLimitExceeded, o.max)
	}
	n, err := o.w.Write(p)
	o.n += int64(n)
	if err != nil {
		return n, err
	}
	// A short write that still stays under the cap is propagated by io.Copy.
	return n, nil
}

// isLoopbackHost reports whether host is a local loopback address. Local
// test servers and the desktop updater are allowed plain HTTP without an
// explicit opt-in because they never leave the machine.
func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	if h == "localhost" {
		return true
	}
	ip, e := netip.ParseAddr(h)
	return e == nil && ip.IsLoopback()
}

// allowPlainHTTPFeed is the explicit operator/test escape hatch for a
// non-loopback plain-HTTP update feed. It is off by default; production
// trusted discovery must use HTTPS.
func allowPlainHTTPFeed() bool {
	if ProductionBuild {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(os.Getenv("LEE_SANDBOX_ALLOW_HTTP_FEED"))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// downloadRedirectPolicy validates every hop. Loopback HTTP is allowed for
// local tests; non-loopback HTTP is only allowed with the explicit opt-in.
// Redirects are capped and each new URL is re-validated (a redirect to a
// non-HTTPS host cannot be laundered through an HTTPS initial URL).
type downloadRedirectPolicy struct {
	maxRedirects int
	allowHTTP    bool
}

func defaultDownloadRedirectPolicy() downloadRedirectPolicy {
	return downloadRedirectPolicy{maxRedirects: 5, allowHTTP: allowPlainHTTPFeed()}
}

func (p downloadRedirectPolicy) check(req *http.Request, via []*http.Request) error {
	if len(via) >= p.maxRedirects {
		return ErrTooManyRedirects
	}
	if req == nil || req.URL == nil {
		return errors.New("redirect target is empty")
	}
	u := req.URL
	if ProductionBuild && !productionFeedAllowed(u.String()) {
		return ErrInsecureRedirect
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return fmt.Errorf("%w: unsupported scheme %q", ErrInsecureRedirect, u.Scheme)
	}
	if u.Scheme == "http" && !isLoopbackHost(u.Hostname()) && !p.allowHTTP {
		return fmt.Errorf("%w: %s", ErrInsecureRedirect, u.Host)
	}
	return nil
}

// newStrictHTTPClient builds a client with the redirect policy and timeout.
func newStrictHTTPClient(timeout time.Duration) *http.Client {
	policy := defaultDownloadRedirectPolicy()
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return policy.check(req, via)
		},
	}
}

// isInstallerOwnedAsset reports whether a root-level file is produced by the
// NSIS/Windows installer rather than by the signed application payload. Such
// files are separated from payload manifest coverage: they need not be
// listed in update-manifest.json, but only the fixed installer allowlist is
// exempt. Any other unlisted file is still rejected.
func isInstallerOwnedAsset(rel string) bool {
	rel = filepath.ToSlash(filepath.Clean(rel))
	// Only the install root: a nested Uninstall.exe could be a planted payload.
	if strings.Contains(rel, "/") {
		return false
	}
	base := strings.ToLower(filepath.Base(rel))
	switch base {
	case "uninstall.exe", "uninstall.dat", "uninstall.log":
		return true
	}
	return false
}

// installerOwnedAssetsForWalk filters a discovered relative path for the
// coverage loop. It returns true when the file is an allowed installer artifact.
func installerOwnedAssetAllowed(rel string) bool {
	return isInstallerOwnedAsset(rel)
}

// ProductionTrustReadiness describes whether a production build can honestly
// claim a trusted release path.
type ProductionTrustReadiness struct {
	Production     bool   `json:"production"`
	Status         string `json:"status"` // PASS | BLOCKED | DEV
	KeysConfigured bool   `json:"keys_configured"`
	FeedConfigured bool   `json:"feed_configured"`
	Reason         string `json:"reason,omitempty"`
}

// The release linker can only set a string via -X.
var releaseMode = "development"
var ProductionBuild = releaseMode == "production"

func productionFeedAllowed(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && !isLoopbackHost(strings.TrimSuffix(u.Hostname(), "."))
}

func ProductionTrustStatus(hasTrustedKeys bool, feedURL string) ProductionTrustReadiness {
	feed := strings.TrimSpace(feedURL)
	feedConfigured := feed != "" && (!ProductionBuild || productionFeedAllowed(feed))
	if !ProductionBuild {
		return ProductionTrustReadiness{
			Production:     false,
			Status:         "DEV",
			KeysConfigured: hasTrustedKeys,
			FeedConfigured: feedConfigured,
			Reason:         "非生产构建；信任状态仅供开发测试，不代表正式发布 PASS",
		}
	}
	if !hasTrustedKeys || !feedConfigured {
		missing := []string{}
		if !hasTrustedKeys {
			missing = append(missing, "trusted release public keys")
		}
		if !feedConfigured {
			missing = append(missing, "signed release feed")
		}
		return ProductionTrustReadiness{
			Production:     true,
			Status:         "BLOCKED",
			KeysConfigured: hasTrustedKeys,
			FeedConfigured: feedConfigured,
			Reason:         "生产构建缺少: " + strings.Join(missing, ", "),
		}
	}
	return ProductionTrustReadiness{
		Production:     true,
		Status:         "PASS",
		KeysConfigured: true,
		FeedConfigured: true,
	}
}

// requireProductionTrust returns ErrProductionTrustBlocked when a production
// build is missing required trust material.
func requireProductionTrust(hasTrustedKeys bool, feedURL string) error {
	st := ProductionTrustStatus(hasTrustedKeys, feedURL)
	if st.Status == "BLOCKED" {
		return fmt.Errorf("%w: %s", ErrProductionTrustBlocked, st.Reason)
	}
	return nil
}

// parseHTTPURL is a small helper for tests/validation.
func parseHTTPURL(raw string) (*url.URL, error) {
	return url.Parse(raw)
}

// trustedKeysConfigured reports whether the build-injected trust set contains
// at least one usable public key. A malformed/empty JSON set is treated as
// unconfigured rather than silently trusted.
func trustedKeysConfigured() bool {
	raw := strings.TrimSpace(TrustedReleaseKeysJSON)
	if raw == "" {
		return false
	}
	var doc struct {
		Keys []struct {
			KeyID        string `json:"key_id"`
			PublicKeyHex string `json:"public_key_hex"`
		} `json:"keys"`
	}
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		return false
	}
	for _, k := range doc.Keys {
		if strings.TrimSpace(k.PublicKeyHex) != "" {
			return true
		}
	}
	return false
}

// ProductionTrustReadiness evaluates the service's effective trust
// configuration for the given feed. In dev builds the status is DEV and is
// never presented as a production PASS.
func (s *Service) ProductionTrustReadiness(feedURL string) ProductionTrustReadiness {
	if strings.TrimSpace(feedURL) == "" {
		feedURL = updateFeedURL()
	}
	return ProductionTrustStatus(trustedKeysConfigured(), feedURL)
}

// requireProductionDiscovery fails closed when a production binary attempts
// trusted discovery without embedded keys or a configured feed.
func requireProductionDiscovery(feedURL string) error {
	if !ProductionBuild {
		return nil
	}
	return requireProductionTrust(trustedKeysConfigured(), feedURL)
}
