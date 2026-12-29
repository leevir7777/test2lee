package sbx

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// F01: trusted discovery. A new client obtains the immutable release
// identity from a signed envelope. Download and Apply must reuse the exact
// same identity; the candidate's own build-info can never establish the
// expected commit.

const (
	envelopeDiscoveryName = "release-envelope.json"
	envelopeSignatureName = "release-envelope.sig"
	releaseIdentityFile   = "release-identity.json"
)

// fetchHTTPBytes GETs a URL with a size cap.
func fetchHTTPBytes(ctx context.Context, rawURL string, maxBytes int64) ([]byte, error) {
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "LeeSandbox/"+BuildVersion)
	// A09: strict redirect/HTTPS policy and fail-closed oversize detection.
	res, err := newStrictHTTPClient(22 * time.Second).Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d", res.StatusCode)
	}
	body, err := readAllLimitedStrict(res.Body, maxBytes)
	if err != nil {
		return nil, fmt.Errorf("读取发现响应失败: %w", err)
	}
	return body, nil
}

// deriveEnvelopeURLs returns candidate envelope/signature URLs for a feed.
// Explicit envelope_url/signature_url win; otherwise the sibling convention
// next to release.json is used.
func deriveEnvelopeURLs(feedURL, explicitEnv, explicitSig string) (envURL, sigURL string) {
	if strings.TrimSpace(explicitEnv) != "" {
		envURL = explicitEnv
		if strings.TrimSpace(explicitSig) != "" {
			sigURL = explicitSig
		} else {
			sigURL = strings.TrimRight(envURL, "/") + ".sig"
		}
		return
	}
	if u, err := url.Parse(feedURL); err == nil && u.Scheme != "" && u.Host != "" {
		dir := filepath.ToSlash(filepath.Dir(u.Path))
		base := u.Scheme + "://" + u.Host
		if dir == "." || dir == "/" {
			envURL = base + "/" + envelopeDiscoveryName
			sigURL = base + "/" + envelopeSignatureName
		} else {
			envURL = base + dir + "/" + envelopeDiscoveryName
			sigURL = base + dir + "/" + envelopeSignatureName
		}
		return
	}
	// Local file feed.
	if strings.HasPrefix(feedURL, "file://") {
		p := strings.TrimPrefix(feedURL, "file://")
		dir := filepath.Dir(p)
		envURL = "file://" + filepath.Join(dir, envelopeDiscoveryName)
		sigURL = "file://" + filepath.Join(dir, envelopeSignatureName)
		return
	}
	return "", ""
}

// loadAcceptedSeq reads the per-channel accepted release sequence.
func (s *Service) loadAcceptedSeq(channel string) int64 {
	ctl, err := s.UpdateControl()
	if err != nil {
		return 0
	}
	seq, err := ctl.AcceptedReleaseSeq(channel)
	if err != nil {
		return 0
	}
	return seq
}

// DiscoverTrustedRelease fetches and verifies the envelope for a feed.
// A missing envelope (404/network) returns a sentinel so the caller can fall
// back to legacy discovery; an invalid signature is a hard security error
// and must never fall back to unsigned bytes.
func (s *Service) DiscoverTrustedRelease(ctx context.Context, feedURL, explicitEnv, explicitSig, zipURL string) (*ReleaseIdentity, error) {
	// A09: a production binary without embedded keys or a configured feed
	// fails closed instead of proceeding to unsigned/implicit trust.
	effectiveFeed := strings.TrimSpace(feedURL)
	if effectiveFeed == "" {
		effectiveFeed = strings.TrimSpace(explicitEnv)
	}
	if err := requireProductionDiscovery(effectiveFeed); err != nil {
		return nil, err
	}
	envURL, sigURL := deriveEnvelopeURLs(feedURL, explicitEnv, explicitSig)
	if envURL == "" {
		return nil, errEnvelopeUnavailable
	}
	rawEnv, err := fetchHTTPBytes(ctx, envURL, 1<<20)
	if err != nil {
		return nil, fmt.Errorf("%w: envelope 获取失败: %v", errEnvelopeUnavailable, err)
	}
	rawSig, err := fetchHTTPBytes(ctx, sigURL, 1<<16)
	if err != nil {
		return nil, fmt.Errorf("%w: signature 获取失败: %v", errEnvelopeUnavailable, err)
	}
	// The signing tool writes hex-encoded signatures; also accept raw
	// 64-byte Ed25519 signatures for other release pipelines.
	sigBytes, err := decodeSignature(rawSig)
	if err != nil {
		if len(rawSig) == ed25519.SignatureSize {
			sigBytes = rawSig
		} else {
			return nil, fmt.Errorf("%w: 签名格式无法识别", ErrReleaseUntrusted)
		}
	}
	accepted := s.loadAcceptedSeq(BuildChannel)
	// Signature/policy verification first; sequence replay is enforced below
	// with one narrow exception: a read-only Check against the exact release
	// already accepted as the running version is idempotent, not a replay.
	id, err := VerifyEnvelope(rawEnv, sigBytes, 0, time.Now())
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrReleaseUntrusted, err)
	}
	if accepted > 0 {
		if id.ReleaseSeq < accepted {
			return nil, fmt.Errorf("%w: release_seq 回放/回退被拒绝: seq=%d accepted=%d",
				ErrReleaseUntrusted, id.ReleaseSeq, accepted)
		}
		if id.ReleaseSeq == accepted && strictVersionNewer(id.Version, BuildVersion) {
			return nil, fmt.Errorf("%w: release_seq 回放/回退被拒绝: seq=%d accepted=%d",
				ErrReleaseUntrusted, id.ReleaseSeq, accepted)
		}
	}
	if zipURL != "" {
		ref, parseErr := url.Parse(strings.TrimSpace(zipURL))
		if parseErr != nil || ref.User != nil || ref.Opaque != "" {
			return nil, fmt.Errorf("%w: 无效更新包地址", ErrReleaseUntrusted)
		}
		if !ref.IsAbs() {
			base, e := url.Parse(effectiveFeed)
			if e != nil || base.Host == "" || ref.Host != "" || strings.HasPrefix(zipURL, "//") {
				return nil, fmt.Errorf("%w: 无效相对地址", ErrReleaseUntrusted)
			}
			ref = base.ResolveReference(ref)
		}
		if ref.Hostname() == "" || defaultDownloadRedirectPolicy().check(&http.Request{URL: ref}, nil) != nil {
			return nil, fmt.Errorf("%w: 不支持的更新包来源", ErrReleaseUntrusted)
		}
		id.ZIPURL = ref.String()
	}
	// Persist immutable identity and discovery cache.
	if err := s.persistReleaseIdentity(id, rawEnv, sigBytes); err != nil {
		return nil, err
	}
	if ctl, cerr := s.UpdateControl(); cerr == nil {
		_ = ctl.UpsertReleaseCache(&ReleaseCacheRecord{
			Channel:        BuildChannel,
			ReleaseID:      id.Envelope.KeyID + ":" + id.Version + ":" + fmt.Sprint(id.ReleaseSeq),
			Version:        id.Version,
			GitCommit:      id.GitCommit,
			ZIPURL:         id.ZIPURL,
			ZIPSHA256:      id.ZIPSHA256,
			ZIPSize:        id.ZIPSize,
			ManifestSHA256: id.ManifestSHA256,
			KeyID:          id.KeyID,
			ReleaseSeq:     id.ReleaseSeq,
			EnvelopeJSON:   string(rawEnv),
			SignatureHex:   hex.EncodeToString(sigBytes),
			CheckedAt:      time.Now().UTC().Format(time.RFC3339Nano),
		})
	}
	return id, nil
}

var errEnvelopeUnavailable = errors.New("envelope unavailable")

func decodeSignature(raw []byte) ([]byte, error) {
	trimmed := strings.TrimSpace(string(raw))
	// Hex encoded (signing tool default).
	if b, err := hex.DecodeString(trimmed); err == nil && len(b) == 64 {
		return b, nil
	}
	return nil, errors.New("signature not hex-encoded 64 bytes")
}

func (s *Service) releaseIdentityDir() string {
	return filepath.Join(s.Paths.Roaming, "updates")
}

// persistReleaseIdentity writes the envelope, signature and a single
// immutable identity JSON. The identity file is the source of truth for
// Download/Apply and is never overwritten by a candidate build-info.
func (s *Service) persistReleaseIdentity(id *ReleaseIdentity, rawEnv, sig []byte) error {
	dir := s.releaseIdentityDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, envelopeDiscoveryName), rawEnv, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, envelopeSignatureName), sig, 0o600); err != nil {
		return err
	}
	payload := map[string]any{
		"version":         id.Version,
		"git_commit":      id.GitCommit,
		"zip_url":         id.ZIPURL,
		"zip_sha256":      id.ZIPSHA256,
		"zip_size":        id.ZIPSize,
		"manifest_sha256": id.ManifestSHA256,
		"key_id":          id.KeyID,
		"release_seq":     id.ReleaseSeq,
		"trusted":         true,
		"envelope":        string(id.EnvelopeBytes),
		"signature_hex":   hex.EncodeToString(id.Signature),
	}
	return writeJSONAtomic(filepath.Join(dir, releaseIdentityFile), payload)
}

// LoadReleaseIdentity reloads and re-verifies the persisted identity. This is
// used by Download/Apply so the expected commit/hash cannot be mutated by a
// later Check or by candidate files.
func (s *Service) LoadReleaseIdentity() (*ReleaseIdentity, error) {
	path := filepath.Join(s.releaseIdentityDir(), releaseIdentityFile)
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var p struct {
		Version        string `json:"version"`
		GitCommit      string `json:"git_commit"`
		ZIPURL         string `json:"zip_url"`
		ZIPSHA256      string `json:"zip_sha256"`
		ZIPSize        int64  `json:"zip_size"`
		ManifestSHA256 string `json:"manifest_sha256"`
		KeyID          string `json:"key_id"`
		ReleaseSeq     int64  `json:"release_seq"`
		Envelope       string `json:"envelope"`
		SignatureHex   string `json:"signature_hex"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, err
	}
	sig, err := hex.DecodeString(p.SignatureHex)
	if err != nil {
		return nil, fmt.Errorf("identity signature decode: %w", err)
	}
	accepted := s.loadAcceptedSeq(BuildChannel)
	// Re-verify signature; sequence replay is only enforced on fresh Check,
	// but a tampered identity must fail everywhere.
	id, err := VerifyEnvelope([]byte(p.Envelope), sig, 0, time.Now())
	if err != nil {
		return nil, err
	}
	if id.Version != p.Version || id.GitCommit != p.GitCommit || id.ZIPSHA256 != p.ZIPSHA256 ||
		id.ManifestSHA256 != p.ManifestSHA256 || id.ReleaseSeq != p.ReleaseSeq {
		return nil, fmt.Errorf("%w: 持久化身份字段与签名 envelope 不一致", ErrReleaseUntrusted)
	}
	id.ZIPURL = p.ZIPURL
	_ = accepted
	return id, nil
}

// markReleaseAccepted persists the accepted sequence after a successful
// apply commit (not merely download).
func (s *Service) markReleaseAccepted(seq int64) {
	ctl, err := s.UpdateControl()
	if err != nil {
		return
	}
	cur, _ := ctl.AcceptedReleaseSeq(BuildChannel)
	if seq > cur {
		_ = ctl.SetAcceptedReleaseSeq(BuildChannel, seq)
	}
}
