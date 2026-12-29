package sbx

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// F09: trusted release envelope. The envelope is signed over its original
// UTF-8 JSON bytes with Ed25519 (detached signature). The client trusts only
// public keys installed out-of-band; a key embedded in the repository is a
// public verification key, never a signing private key. Production signing
// keys are injected at release build time and are never committed or logged.

const (
	releaseEnvelopeSchemaVersion = 1
	releaseEnvelopeFileName      = "release-envelope.json"
	releaseEnvelopeSigFileName   = "release-envelope.sig"
	releaseLegacyFeedFileName    = "release.json"
	// minTrustedClientVersion is the first build that verifies envelopes.
	// Unsigned feeds are rejected for ordinary updates from this version on;
	// 0.2.29 and older remain on the explicitly marked legacy migration path.
	minTrustedClientVersion = "0.2.30"
	releaseTrustFileName    = "release-trust.json"
)

// BuildChannel is the release channel this binary belongs to. It may be
// overridden by release build ldflags. It is not a secret.
var BuildChannel = "stable"

// TrustedReleaseKeysJSON is an optional build-time injected JSON trust set.
// Format: {"keys":[{"key_id":"...","public_key_hex":"<64 hex>"}]}.
// Test builds inject an isolated test key here; production release builds
// inject the root key delivered through the trusted installer.
var TrustedReleaseKeysJSON = ""

// ReleaseEnvelope is the immutable release identity signed by the release
// pipeline. It pins the ZIP bytes, the internal manifest bytes and the
// expected binary commit. It must never be constructed from the candidate's
// own build-info.
type ReleaseEnvelope struct {
	Schema         int    `json:"schema"`
	KeyID          string `json:"key_id"`
	Channel        string `json:"channel"`
	Version        string `json:"version"`
	GitCommit      string `json:"git_commit"`
	OS             string `json:"os"`
	Arch           string `json:"arch"`
	ReleaseSeq     int64  `json:"release_seq"`
	IssuedAt       string `json:"issued_at"`
	ExpiresAt      string `json:"expires_at"`
	ZIPSize        int64  `json:"zip_size"`
	ZIPSHA256      string `json:"zip_sha256"`
	ManifestSHA256 string `json:"manifest_sha256"`
	MinUpdater     string `json:"min_updater"`
}

// ReleaseIdentity is the verified, immutable identity for one update job.
// Every Check/Download/Apply step must read the same struct.
type ReleaseIdentity struct {
	Envelope        *ReleaseEnvelope
	EnvelopeBytes   []byte
	Signature       []byte
	KeyID           string
	ReleaseSeq      int64
	Version         string
	GitCommit       string
	ZIPURL          string
	ZIPSHA256       string
	ZIPSize         int64
	ManifestSHA256  string
	Trusted         bool
	LegacyMigration bool
	FeedURL         string
}

// TrustedReleaseKey is one Ed25519 verification key.
type TrustedReleaseKey struct {
	KeyID        string `json:"key_id"`
	PublicKeyHex string `json:"public_key_hex"`
	Comment      string `json:"comment,omitempty"`
}

type releaseTrustFile struct {
	Keys []TrustedReleaseKey `json:"keys"`
}

// ErrReleaseUntrusted is returned when an envelope cannot be verified against
// the installed trust set or fails release policy checks.
var ErrReleaseUntrusted = errors.New("发布包未通过可信签名校验")

// trustedReleaseKeys loads the build-injected key set and the out-of-band
// trust file (next to the executable or $LEE_SANDBOX_RELEASE_TRUST). At least
// one key is required; a missing trust store is fail-closed.
func trustedReleaseKeys() (map[string]ed25519.PublicKey, error) {
	keys := map[string]ed25519.PublicKey{}
	merge := func(raw []byte, source string) error {
		var tf releaseTrustFile
		if err := json.Unmarshal(raw, &tf); err != nil {
			return fmt.Errorf("%s: 信任文件解析失败: %w", source, err)
		}
		for _, k := range tf.Keys {
			id := strings.TrimSpace(k.KeyID)
			if id == "" {
				continue
			}
			rawHex := strings.TrimSpace(k.PublicKeyHex)
			if !validSHA256Hex(rawHex) || len(rawHex) != 64 {
				// ed25519 public key is 32 bytes = 64 hex chars.
				return fmt.Errorf("%s: key %s 公钥格式非法", source, id)
			}
			pub, err := hex.DecodeString(rawHex)
			if err != nil || len(pub) != ed25519.PublicKeySize {
				return fmt.Errorf("%s: key %s 公钥解码失败", source, id)
			}
			keys[id] = ed25519.PublicKey(pub)
		}
		return nil
	}
	if strings.TrimSpace(TrustedReleaseKeysJSON) != "" {
		if err := merge([]byte(TrustedReleaseKeysJSON), "build-injected trust"); err != nil {
			return nil, err
		}
	}
	path := strings.TrimSpace(os.Getenv("LEE_SANDBOX_RELEASE_TRUST"))
	if path == "" {
		if exe, err := os.Executable(); err == nil {
			path = filepath.Join(filepath.Dir(exe), releaseTrustFileName)
		}
	}
	if path != "" {
		if raw, err := os.ReadFile(path); err == nil {
			if err := merge(raw, path); err != nil {
				return nil, err
			}
		} else if !os.IsNotExist(err) {
			return nil, fmt.Errorf("读取发布信任文件失败: %w", err)
		}
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("%w: 未安装任何可信发布公钥（构建注入或 %s）", ErrReleaseUntrusted, releaseTrustFileName)
	}
	return keys, nil
}

// verifyEnvelopeSignature checks the detached Ed25519 signature over the
// original envelope bytes.
func verifyEnvelopeSignature(env *ReleaseEnvelope, rawBytes, sig []byte, keys map[string]ed25519.PublicKey) error {
	if env == nil {
		return fmt.Errorf("%w: envelope 为空", ErrReleaseUntrusted)
	}
	pub, ok := keys[strings.TrimSpace(env.KeyID)]
	if !ok {
		return fmt.Errorf("%w: 未知 key_id=%q", ErrReleaseUntrusted, env.KeyID)
	}
	if len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("%w: 签名长度非法", ErrReleaseUntrusted)
	}
	if !ed25519.Verify(pub, rawBytes, sig) {
		return fmt.Errorf("%w: Ed25519 签名不匹配 key_id=%s", ErrReleaseUntrusted, env.KeyID)
	}
	return nil
}

// ValidateEnvelopePolicy performs all non-cryptographic release policy checks
// except replay sequence, which the caller supplies via acceptedSeq. It
// compares the running client's BuildVersion against min_updater.
func ValidateEnvelopePolicy(env *ReleaseEnvelope, now time.Time, acceptedSeq int64) error {
	return validateEnvelopePolicyForVersion(env, now, acceptedSeq, BuildVersion)
}

// validateEnvelopePolicyForVersion is the testable form. currentVersion is the
// running updater's semantic version (BuildVersion in production).
func validateEnvelopePolicyForVersion(env *ReleaseEnvelope, now time.Time, acceptedSeq int64, currentVersion string) error {
	if env == nil {
		return fmt.Errorf("%w: envelope 为空", ErrReleaseUntrusted)
	}
	if env.Schema != releaseEnvelopeSchemaVersion {
		return fmt.Errorf("%w: 不支持的 envelope schema=%d", ErrReleaseUntrusted, env.Schema)
	}
	for field, val := range map[string]string{
		"key_id": env.KeyID, "channel": env.Channel, "version": env.Version,
		"git_commit": env.GitCommit, "os": env.OS, "arch": env.Arch,
		"issued_at": env.IssuedAt, "expires_at": env.ExpiresAt,
		"zip_sha256": env.ZIPSHA256, "manifest_sha256": env.ManifestSHA256,
		"min_updater": env.MinUpdater,
	} {
		if strings.TrimSpace(val) == "" {
			return fmt.Errorf("%w: envelope 缺少字段 %s", ErrReleaseUntrusted, field)
		}
	}
	if _, err := ParseStrictSemVer(env.Version); err != nil {
		return fmt.Errorf("%w: version 非法: %v", ErrReleaseUntrusted, err)
	}
	minUpdater, err := ParseStrictSemVer(env.MinUpdater)
	if err != nil {
		return fmt.Errorf("%w: min_updater 非法: %v", ErrReleaseUntrusted, err)
	}
	current, err := ParseStrictSemVer(currentVersion)
	if err != nil {
		// A client that cannot establish its own version must not accept a
		// release whose minimum updater requirement can be checked.
		return fmt.Errorf("%w: 当前客户端版本无法解析为 SemVer: %q: %v", ErrReleaseUntrusted, currentVersion, err)
	}
	if current.Compare(minUpdater) < 0 {
		return fmt.Errorf("%w: 当前更新器版本 %s 低于 envelope 要求的最低版本 %s",
			ErrReleaseUntrusted, current.Raw, minUpdater.Raw)
	}
	if len(strings.TrimSpace(env.GitCommit)) < 7 {
		return fmt.Errorf("%w: git_commit 过短或缺失", ErrReleaseUntrusted)
	}
	if !validSHA256Hex(env.ZIPSHA256) || !validSHA256Hex(env.ManifestSHA256) {
		return fmt.Errorf("%w: zip/manifest 摘要不是合法 SHA-256", ErrReleaseUntrusted)
	}
	if env.ZIPSize < 0 {
		return fmt.Errorf("%w: zip_size 为负", ErrReleaseUntrusted)
	}
	if env.ReleaseSeq <= 0 {
		return fmt.Errorf("%w: release_seq 非法", ErrReleaseUntrusted)
	}
	if env.Channel != BuildChannel {
		return fmt.Errorf("%w: channel 不匹配: envelope=%s client=%s", ErrReleaseUntrusted, env.Channel, BuildChannel)
	}
	if env.OS != runtime.GOOS || env.Arch != runtime.GOARCH {
		return fmt.Errorf("%w: 平台不匹配: envelope=%s/%s client=%s/%s",
			ErrReleaseUntrusted, env.OS, env.Arch, runtime.GOOS, runtime.GOARCH)
	}
	issued, err := time.Parse(time.RFC3339, env.IssuedAt)
	if err != nil {
		return fmt.Errorf("%w: issued_at 非法: %v", ErrReleaseUntrusted, err)
	}
	expires, err := time.Parse(time.RFC3339, env.ExpiresAt)
	if err != nil {
		return fmt.Errorf("%w: expires_at 非法: %v", ErrReleaseUntrusted, err)
	}
	// Five minutes of clock skew tolerance for issued-at.
	if issued.After(now.Add(5 * time.Minute)) {
		return fmt.Errorf("%w: envelope 尚未生效（issued_at 在未来）", ErrReleaseUntrusted)
	}
	if !expires.After(now) {
		return fmt.Errorf("%w: envelope 已过期", ErrReleaseUntrusted)
	}
	if acceptedSeq > 0 && env.ReleaseSeq <= acceptedSeq {
		return fmt.Errorf("%w: release_seq 回放/回退被拒绝: seq=%d accepted=%d",
			ErrReleaseUntrusted, env.ReleaseSeq, acceptedSeq)
	}
	return nil
}

// VerifyEnvelope parses, signature-checks and policy-validates an envelope.
// acceptedSeq is the highest accepted sequence for this channel (0 on first
// install). The returned identity owns the verified bytes.
func VerifyEnvelope(rawBytes, sig []byte, acceptedSeq int64, now time.Time) (*ReleaseIdentity, error) {
	keys, err := trustedReleaseKeys()
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(strings.NewReader(string(rawBytes)))
	dec.DisallowUnknownFields()
	var env ReleaseEnvelope
	if err := dec.Decode(&env); err != nil {
		return nil, fmt.Errorf("%w: envelope JSON 解析失败: %v", ErrReleaseUntrusted, err)
	}
	if err := verifyEnvelopeSignature(&env, rawBytes, sig, keys); err != nil {
		return nil, err
	}
	if err := validateEnvelopePolicyForVersion(&env, now, acceptedSeq, BuildVersion); err != nil {
		return nil, err
	}
	return &ReleaseIdentity{
		Envelope:       &env,
		EnvelopeBytes:  append([]byte(nil), rawBytes...),
		Signature:      append([]byte(nil), sig...),
		KeyID:          env.KeyID,
		ReleaseSeq:     env.ReleaseSeq,
		Version:        env.Version,
		GitCommit:      env.GitCommit,
		ZIPSHA256:      normalizeHexLower(env.ZIPSHA256),
		ZIPSize:        env.ZIPSize,
		ManifestSHA256: normalizeHexLower(env.ManifestSHA256),
		Trusted:        true,
	}, nil
}

// hashFileSHA256 returns lowercase hex digest and size.
func hashFileSHA256(path string) (string, int64, error) {
	return hashFileWithSize(path)
}

// verifyEnvelopePackageBytes checks the downloaded ZIP's actual size and
// digest against the immutable envelope.
func verifyEnvelopePackageBytes(zipPath string, id *ReleaseIdentity) error {
	if id == nil || id.Envelope == nil {
		return fmt.Errorf("%w: 缺少已验证 release identity", ErrReleaseUntrusted)
	}
	st, err := os.Stat(zipPath)
	if err != nil {
		return fmt.Errorf("读取下载包失败: %w", err)
	}
	if st.Size() != id.ZIPSize {
		return fmt.Errorf("%w: ZIP 大小不匹配: 期望 %d 实际 %d", ErrReleaseUntrusted, id.ZIPSize, st.Size())
	}
	sum, _, err := hashFileSHA256(zipPath)
	if err != nil {
		return fmt.Errorf("计算 ZIP 摘要失败: %w", err)
	}
	if sum != id.ZIPSHA256 {
		return fmt.Errorf("%w: ZIP SHA-256 不匹配: 期望 %s 实际 %s", ErrReleaseUntrusted, id.ZIPSHA256, sum)
	}
	return nil
}

// verifyInternalManifestHash pins the extracted update-manifest.json bytes to
// the digest signed by the envelope.
func verifyInternalManifestHash(candidateDir string, id *ReleaseIdentity) error {
	if id == nil {
		return fmt.Errorf("%w: 缺少 release identity", ErrReleaseUntrusted)
	}
	manifestPath := filepath.Join(candidateDir, updateManifestName)
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return fmt.Errorf("%w: 缺少内部清单 %s: %v", ErrReleaseUntrusted, updateManifestName, err)
	}
	sum := sha256.Sum256(raw)
	actual := hex.EncodeToString(sum[:])
	if actual != id.ManifestSHA256 {
		return fmt.Errorf("%w: 内部清单 SHA-256 不匹配: 期望 %s 实际 %s",
			ErrReleaseUntrusted, id.ManifestSHA256, actual)
	}
	return nil
}

// isTrustedClientBuild reports whether the running binary is at or above the
// first envelope-verifying release. Used to decide whether an unsigned feed is
// rejected or explicitly downgraded to legacy migration.
func isTrustedClientBuild(version string) bool {
	cur, err := ParseStrictSemVer(version)
	if err != nil {
		// Dev/non-canonical builds fail closed for ordinary auto-update.
		return false
	}
	min, _ := ParseStrictSemVer(minTrustedClientVersion)
	return cur.Compare(min) >= 0
}
