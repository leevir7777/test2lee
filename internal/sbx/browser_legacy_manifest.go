package sbx

import (
	"crypto/sha256"
	"fmt"
	"path/filepath"
	"strings"
)

// Only these locally built releases have been checked against the current
// locale worker protocol. A manifest found beside a process is NOT a trust
// root. Its exact digest must already have been pinned in this build.
// Keep this migration limited to the 0.2.34 local test train. Signed
// production releases must establish their own authenticated provenance.
type priorBrowserRelease struct {
	commitPrefix, version, digest string
}

var priorBrowserReleases = [...]priorBrowserRelease{
	{"634eea6e8e", "0.2.34-test.43", "a89d0dc53c8f53071103e6448641463d0a5aaf30ad900a6facfbd72bac7d79e9"},
	{"a32b97dc78", "0.2.34-test.44", "599ea4105b69a3b142b357c8be08c5bfbe34ede50ffa04395873e8590d1dcb45"},
	{"07dea7bc4a", "0.2.34-test.45", "8c2d245a16e5c5183ad9f462e4a665a3222f2280363d64dbeee971a567737428"},
	{"660aa15f46", "0.2.34-test.46", "66722bf86dd725d47a8371cfc5ca0420e0c7b6b52dac24add255c514966d8cf8"},
	{"911fcf1eab", "0.2.34-test.47", "ebf308ccf86dda9ad09a5bceb8364efb4b392ddfcd4cb77821ce699904a59321"},
	{"96c4072b45", "0.2.34-test.48", "1cf5114dc277ebcecf18331243a0161c8aa59ceb1e881247778b4361161c8093"},
	{"b96ed5e8c3", "0.2.34-test.49", "ce56534c224c8dc8836f1231cd94fd08260fe13fe3e99690feb58abfc0fc0333"},
	{"b808a4b2fa", "0.2.34-test.50", "0014d9769398cc8bdb9a2c1824435e5f5841b8f6dbee3ed56b841eede8c81f96"},
	{"df3ff973b5", "0.2.34-test.51", "a6c548c7927239db09aeff365fa0cc3415cc36e252b4b4a3c0bf251610c471a6"},
	{"26552c2089", "0.2.34-test.52", "1c83509cffdc47452140d20eacb79f41121da0c7111e9db3c65f8d719c703403"},
	{"afd43a4a52", "0.2.34-test.53", "f576ba3a5ba40112a20f2cc391688d8aac098796a783342ef0dc652af5bb7b54"},
	{"fe6c827ddb", "0.2.34-test.54", "5ee27c6aa35f0b53303e0c2f7f388992d8aa05a0b8dc82faa1ef3476ca1a6770"},
	{"008dbefa1e", "0.2.34-test.55", "e610d18d31cc475e6d8778721b42962957c80ce6444175cd4437ea87d29fc302"},
	{"ed5662b440", "0.2.34-test.56", "61d6ad88ba22cb1d1f7ff45a45be9561e41255401b7a63c52295f9fbca4fafd9"},
	{"121c79ac9a", "0.2.34-test.57", "15b9ff7be231a0a806b2cb640b60aa122fa9d89d36190890632428126afcc527"},
	{"dbb03d86b3", "0.2.34-test.59", "c953b2b6dceb517bb52b1d71097a5c47747ba90db9f8047a368acbf34e66bd17"},
}

func (old priorBrowserRelease) matches(raw []byte, m updateReleaseManifest) bool {
	return fmt.Sprintf("%x", sha256.Sum256(raw)) == old.digest && m.Version == old.version &&
		len(m.GitCommit) == 40 && strings.HasPrefix(m.GitCommit, old.commitPrefix)
}
func browserPairPeer(image string) string {
	switch strings.ToLower(filepath.Base(image)) {
	case "leesandbox.exe":
		return filepath.Join(filepath.Dir(image), "sandbox.exe")
	case "sandbox.exe":
		return filepath.Join(filepath.Dir(image), "LeeSandbox.exe")
	}
	return ""
}

// This only establishes version compatibility. PID, birth time, arguments,
// session, socket pair, selected browser, profile and route remain required.
func compatiblePriorWorker(self, worker string) bool {
	if !filepath.IsAbs(self) || !filepath.IsAbs(worker) || filepath.Clean(self) != self || filepath.Clean(worker) != worker ||
		!strings.HasPrefix(BuildVersion, "0.2.34-test.") || len(BuildCommit) != 40 || strings.Trim(BuildCommit, "0123456789abcdef") != "" {
		return false
	}
	here, there := filepath.Dir(self), filepath.Dir(worker)
	if !strings.EqualFold(filepath.Dir(here), filepath.Dir(there)) || !strings.EqualFold(filepath.Base(here), "LocalCheck-"+BuildCommit[:10]) ||
		strings.EqualFold(here, there) {
		return false
	}
	serial := strings.TrimPrefix(BuildVersion, "0.2.34-test.")
	if len(serial) < 1 || len(serial) > 8 || strings.Trim(serial, "0123456789") != "" {
		return false
	}
	current, err := ParseStrictSemVer(BuildVersion)
	if err != nil {
		return false
	}
	for i := range priorBrowserReleases {
		old := &priorBrowserReleases[i]
		if !strings.EqualFold(filepath.Base(there), "LocalCheck-"+old.commitPrefix) {
			continue
		}
		previous, err := ParseStrictSemVer(old.version)
		if err != nil || current.Compare(previous) <= 0 {
			return false
		}
		return verifiedBrowserPair(self, browserPairPeer(self), nil) && verifiedBrowserPair(worker, browserPairPeer(worker), old)
	}
	return false
}
