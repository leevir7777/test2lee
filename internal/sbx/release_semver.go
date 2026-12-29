package sbx

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
)

// Strict semantic version parsing for trusted releases. The legacy
// normalizeVersion/versionNewer helpers remain for unsigned 0.2.28-era feeds
// and must not be used to decide trust or install directories.
//
// SemVer 2.0.0: major.minor.patch, numeric identifiers without leading
// zeroes (except "0"), optional prerelease and build metadata. Build metadata
// is ignored for precedence but retained for display.

var semverPattern = regexp.MustCompile(`^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z-.]+))?(?:\+([0-9A-Za-z-.]+))?$`)

// ErrInvalidSemVer is returned when a trusted release version is not a
// canonical strict SemVer string.
var ErrInvalidSemVer = errors.New("严格 SemVer 解析失败")

// SemVer is a parsed semantic version.
type SemVer struct {
	Major      int
	Minor      int
	Patch      int
	Prerelease string
	Build      string
	Raw        string
}

// ParseStrictSemVer parses a canonical SemVer string. A leading "v" is
// accepted for feed compatibility, but leading zeroes in numeric parts and
// malformed prerelease identifiers are rejected.
func ParseStrictSemVer(s string) (SemVer, error) {
	raw := strings.TrimSpace(s)
	if raw == "" {
		return SemVer{}, fmt.Errorf("%w: 空版本", ErrInvalidSemVer)
	}
	m := semverPattern.FindStringSubmatch(raw)
	if m == nil {
		return SemVer{}, fmt.Errorf("%w: %q", ErrInvalidSemVer, s)
	}
	nums := make([]int, 3)
	for i := 0; i < 3; i++ {
		tok := m[i+1]
		if len(tok) > 1 && tok[0] == '0' {
			return SemVer{}, fmt.Errorf("%w: 数字段 %q 含前导零", ErrInvalidSemVer, tok)
		}
		n, err := strconv.Atoi(tok)
		if err != nil {
			return SemVer{}, fmt.Errorf("%w: %q: %v", ErrInvalidSemVer, tok, err)
		}
		nums[i] = n
	}
	if pre := m[4]; pre != "" {
		for _, id := range strings.Split(pre, ".") {
			if id == "" {
				return SemVer{}, fmt.Errorf("%w: 预发布标识为空", ErrInvalidSemVer)
			}
			if isAllDigits(id) && len(id) > 1 && id[0] == '0' {
				return SemVer{}, fmt.Errorf("%w: 预发布数字标识 %q 含前导零", ErrInvalidSemVer, id)
			}
		}
	}
	return SemVer{
		Major:      nums[0],
		Minor:      nums[1],
		Patch:      nums[2],
		Prerelease: m[4],
		Build:      m[5],
		Raw:        strings.TrimPrefix(raw, "v"),
	}, nil
}

func isAllDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}

// Compare returns -1, 0 or 1 according to SemVer precedence. Prerelease
// versions have lower precedence than the associated normal version.
func (v SemVer) Compare(other SemVer) int {
	for _, pair := range [][2]int{{v.Major, other.Major}, {v.Minor, other.Minor}, {v.Patch, other.Patch}} {
		if pair[0] != pair[1] {
			if pair[0] < pair[1] {
				return -1
			}
			return 1
		}
	}
	switch {
	case v.Prerelease == "" && other.Prerelease == "":
		return 0
	case v.Prerelease == "":
		return 1
	case other.Prerelease == "":
		return -1
	default:
		return comparePrerelease(v.Prerelease, other.Prerelease)
	}
}

func comparePrerelease(a, b string) int {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) && i < len(pb); i++ {
		ad, bd := isAllDigits(pa[i]), isAllDigits(pb[i])
		switch {
		case ad && bd:
			an, _ := strconv.Atoi(pa[i])
			bn, _ := strconv.Atoi(pb[i])
			if an != bn {
				if an < bn {
					return -1
				}
				return 1
			}
		case ad:
			return -1 // numeric identifiers have lower precedence than strings
		case bd:
			return 1
		default:
			if pa[i] != pb[i] {
				if pa[i] < pb[i] {
					return -1
				}
				return 1
			}
		}
	}
	switch {
	case len(pa) < len(pb):
		return -1
	case len(pa) > len(pb):
		return 1
	default:
		return 0
	}
}

// String returns the canonical version without build metadata (build metadata
// does not affect precedence and must not be part of an install directory).
func (v SemVer) String() string {
	s := fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch)
	if v.Prerelease != "" {
		s += "-" + v.Prerelease
	}
	return s
}

// strictVersionNewer reports whether latest is strictly newer than current
// using SemVer precedence. Invalid versions never compare newer.
func strictVersionNewer(latest, current string) bool {
	l, err := ParseStrictSemVer(latest)
	if err != nil {
		return false
	}
	c, err := ParseStrictSemVer(current)
	if err != nil {
		return false
	}
	return l.Compare(c) > 0
}

// isLegacyDBPointerTarget reports whether a rollback target predates the
// active-db-pointer generation layout (0.2.30). Such releases do not read
// active-db-pointer.json and always open Roaming/state.db, so the current
// effective database must be materialized at the default path before the
// old process is started. Invalid versions are treated as non-legacy to
// avoid changing behavior for unknown feed strings.
func isLegacyDBPointerTarget(targetVersion string) bool {
	target, err := ParseStrictSemVer(targetVersion)
	if err != nil {
		return false
	}
	base, err := ParseStrictSemVer(minTrustedClientVersion)
	if err != nil {
		return false
	}
	return target.Compare(base) < 0
}

// sameFilePath reports whether two paths refer to the same file location
// after cleaning and case-folding on Windows.
func sameFilePath(a, b string) bool {
	ca := filepath.Clean(a)
	cb := filepath.Clean(b)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(ca, cb)
	}
	return ca == cb
}

var safeVersionDirPattern = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// safeVersionInstallDir validates a version string used as a single install
// directory component. It rejects path separators, traversal, Windows ADS,
// reserved device names and trailing dots/spaces.
func safeVersionInstallDir(version string) (string, error) {
	v := strings.TrimSpace(version)
	if v == "" || v == "." || v == ".." {
		return "", fmt.Errorf("%w: 非法版本目录 %q", ErrInvalidSemVer, version)
	}
	if strings.ContainsAny(v, `/\:`) || strings.Contains(v, "..") {
		return "", fmt.Errorf("%w: 版本路径含分隔符/穿越/ADS: %q", ErrInvalidSemVer, version)
	}
	if !safeVersionDirPattern.MatchString(v) {
		return "", fmt.Errorf("%w: 版本目录含非法字符: %q", ErrInvalidSemVer, version)
	}
	if strings.HasSuffix(v, ".") || strings.HasSuffix(v, " ") {
		return "", fmt.Errorf("%w: 版本目录尾点/尾空格: %q", ErrInvalidSemVer, version)
	}
	base := strings.ToUpper(strings.SplitN(v, ".", 2)[0])
	if reservedWindowsDeviceNames[base] {
		return "", fmt.Errorf("%w: 版本目录使用 Windows 保留设备名: %q", ErrInvalidSemVer, v)
	}
	return v, nil
}

var reservedWindowsDeviceNames = map[string]bool{
	"CON": true, "PRN": true, "AUX": true, "NUL": true,
	"COM1": true, "COM2": true, "COM3": true, "COM4": true, "COM5": true,
	"COM6": true, "COM7": true, "COM8": true, "COM9": true,
	"LPT1": true, "LPT2": true, "LPT3": true, "LPT4": true, "LPT5": true,
	"LPT6": true, "LPT7": true, "LPT8": true, "LPT9": true,
}

// validSHA256Hex enforces the exact 64-character hex digest form.
func validSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, r := range s {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
			return false
		}
	}
	return true
}

// normalizeHexLower lowercases a valid digest.
func normalizeHexLower(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}
