package sbx

import (
	"errors"
	"strings"
	"testing"
)

// R7-P1-12 / R7-P2-01: guest-wide proxy configuration must keep credentials out
// of world-readable files and must surface write failures instead of logging
// success.

const rc7TestProxyPW = "s3cr3tPw-rc7"

func rc7TestGuestSpec() GuestProxySpec {
	return GuestProxySpec{
		Host:     "172.17.0.1",
		Port:     7890,
		Username: "rc7user",
		Password: rc7TestProxyPW,
		HTTPURL:  "http://rc7user:" + rc7TestProxyPW + "@172.17.0.1:7890",
		ALLURL:   "http://rc7user:" + rc7TestProxyPW + "@172.17.0.1:7890",
	}
}

// heredocBlock returns the text between a `cat >`/`cat >>` heredoc opener
// for path and its closing marker.
func heredocBlock(t *testing.T, script, path, marker string) string {
	t.Helper()
	var i int = -1
	var start string
	for _, pre := range []string{"cat >", "cat >>"} {
		candidate := pre + path + " <<'" + marker + "'\n"
		if idx := strings.Index(script, candidate); idx >= 0 {
			i = idx
			start = candidate
			break
		}
	}
	if i < 0 {
		t.Fatalf("heredoc for %s not found", path)
	}
	bodyStart := i + len(start)
	end := "\n" + marker + "\n"
	j := strings.Index(script[bodyStart:], end)
	if j < 0 {
		t.Fatalf("closing marker %s for %s not found", marker, path)
	}
	return script[bodyStart : bodyStart+j]
}

func TestRC7GuestGlobalProxyCredentialSeparation(t *testing.T) {
	spec := rc7TestGuestSpec()
	body := ClaudeProxyProfileScriptForSpec(spec)
	if body == "" {
		t.Fatal("proxy body must render for a full spec")
	}
	script, err := renderGuestGlobalProxyScript(spec, body)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	if strings.TrimSpace(script) == "" {
		t.Fatal("empty setup script")
	}

	// 1) Secret env file: content + 0640 + root ownership.
	envBlock := heredocBlock(t, script, "$tmpenv", "LEE_SANDBOX_PROXY_ENV_EOF")
	if !strings.Contains(envBlock, rc7TestProxyPW) {
		t.Fatal("proxy.env must carry the authenticated URL/credentials")
	}
	if !strings.Contains(envBlock, "LEE_PROXY_USERNAME=") ||
		!strings.Contains(envBlock, "rc7user") {
		t.Fatal("proxy.env must export the username for the git helper")
	}
	if !strings.Contains(envBlock, "LEE_PROXY_PASSWORD=") {
		t.Fatal("proxy.env must export the password for the git helper")
	}
	if !strings.Contains(script, "chmod 0640 $tmpenv") {
		t.Fatal("proxy.env must be mode 0640")
	}
	if !strings.Contains(script, "chown root:workspace $tmpenv") {
		t.Fatal("proxy.env must be owned by root")
	}

	// 2) profile.d is a source-only stub with no secret and 0644.
	profileBlock := heredocBlock(t, script, ClaudeProxyProfile, "LEE_SANDBOX_PROFILE_EOF")
	if strings.Contains(profileBlock, rc7TestProxyPW) || strings.Contains(profileBlock, "http://") {
		t.Fatalf("profile.d must not contain proxy credentials/URLs, got:\n%s", profileBlock)
	}
	if !strings.Contains(profileBlock, ". "+guestProxyEnvFile) {
		t.Fatalf("profile.d must only source proxy.env, got:\n%s", profileBlock)
	}
	if !strings.Contains(script, "chmod 0644 "+ClaudeProxyProfile) {
		t.Fatal("profile.d must be 0644")
	}

	// zsh hook sources the same file.
	if !strings.Contains(script, "grep -qsF") ||
		!strings.Contains(script, "source "+ClaudeProxyProfile) {
		t.Fatal("zsh zshenv must get an idempotent source hook")
	}

	// 3) /etc/profile top-source for login bash.
	if !strings.Contains(script, guestProxyProfileMarker+"_BEGIN") ||
		!strings.Contains(script, "[ -r "+guestProxyEnvFile+" ] && . "+guestProxyEnvFile) {
		t.Fatal("/etc/profile must source proxy.env at the top via a marker block")
	}

	// 4) /etc/environment: BASH_ENV + credential-free endpoint + NO_PROXY,
	// and never the password.
	envEtc := heredocBlock(t, script, "/etc/environment", "LEE_SANDBOX_ENV_EOF")
	if strings.Contains(envEtc, rc7TestProxyPW) || strings.Contains(envEtc, "rc7user:") {
		t.Fatalf("/etc/environment must not carry credentials, got:\n%s", envEtc)
	}
	for _, want := range []string{
		"BASH_ENV=" + guestProxyEnvFile,
		"HTTP_PROXY=http://172.17.0.1:7890",
		"HTTPS_PROXY=http://172.17.0.1:7890",
		"ALL_PROXY=http://172.17.0.1:7890",
		"NO_PROXY=localhost,127.0.0.1,::1",
	} {
		if !strings.Contains(envEtc, want) {
			t.Errorf("/etc/environment missing %q in:\n%s", want, envEtc)
		}
	}
	if strings.Contains(script, "chmod 0644 /etc/environment") == false {
		t.Fatal("/etc/environment must remain 0644")
	}

	// 5) apt config 0600 with authenticated URL.
	aptBlock := heredocBlock(t, script, guestProxyAptConf, "LEE_SANDBOX_APT_EOF")
	if !strings.Contains(aptBlock, "Acquire::http::Proxy") ||
		!strings.Contains(aptBlock, rc7TestProxyPW) {
		t.Fatalf("apt conf must set authenticated proxy, got:\n%s", aptBlock)
	}
	if !strings.Contains(script, "chmod 0600 "+guestProxyAptConf) ||
		!strings.Contains(script, "chown root:root "+guestProxyAptConf) {
		t.Fatal("apt conf must be root:root 0600")
	}

	// 6) git: system config uses the credential-free endpoint; auth is via a
	// 0755 helper that reads proxy.env. No git config command may embed the pw.
	gitHelper := heredocBlock(t, script, guestProxyGitHelper, "LEE_SANDBOX_GIT_HELPER_EOF")
	if strings.Contains(gitHelper, rc7TestProxyPW) {
		t.Fatal("git credential helper must not hardcode the password")
	}
	if !strings.Contains(gitHelper, guestProxyEnvFile) ||
		!strings.Contains(gitHelper, "LEE_PROXY_PASSWORD") {
		t.Fatal("git helper must source proxy.env and emit the password")
	}
	if !strings.Contains(gitHelper, "172.17.0.1") {
		t.Fatal("git helper must scope answers to the proxy host")
	}
	if !strings.Contains(script, "chmod 0755 "+guestProxyGitHelper) {
		t.Fatal("git helper must be executable")
	}
	for _, line := range strings.Split(script, "\n") {
		if strings.Contains(line, "git config") {
			if strings.Contains(line, rc7TestProxyPW) || strings.Contains(line, "rc7user:") {
				t.Errorf("git config command must not embed credentials: %s", line)
			}
		}
	}
	var gitProxyLine string
	for _, line := range strings.Split(script, "\n") {
		if strings.Contains(line, "git config --system http.proxy") {
			gitProxyLine = line
			break
		}
	}
	if gitProxyLine == "" || !strings.Contains(gitProxyLine, "http://172.17.0.1:7890") {
		t.Fatalf("git http.proxy must use the credential-free URL, got: %q", gitProxyLine)
	}
	if !strings.Contains(script, "credential.http://172.17.0.1:7890.helper") {
		t.Fatal("git credential.helper must be configured")
	}

	// 7) npm globalrc 0600.
	npmBlock := heredocBlock(t, script, guestProxyNpmrc, "LEE_SANDBOX_NPM_EOF")
	if !strings.Contains(npmBlock, "proxy=") || !strings.Contains(npmBlock, rc7TestProxyPW) {
		t.Fatalf("npmrc must carry the authenticated proxy, got:\n%s", npmBlock)
	}
	if !strings.Contains(script, "chmod 0640 "+guestProxyNpmrc) ||
		!strings.Contains(script, "chown root:workspace "+guestProxyNpmrc) {
		t.Fatal("npmrc must be root-managed 0640")
	}

	// 8) systemd manager drop-in 0600.
	sysdBlock := heredocBlock(t, script, guestProxySystemdConf, "LEE_SANDBOX_SYSTEMD_EOF")
	if !strings.Contains(sysdBlock, "[Manager]") ||
		!strings.Contains(sysdBlock, "DefaultEnvironment=") ||
		strings.Contains(sysdBlock, rc7TestProxyPW) {
		t.Fatalf("systemd drop-in must not disclose credentials in DefaultEnvironment, got:\n%s", sysdBlock)
	}
	if !strings.Contains(script, "chmod 0600 "+guestProxySystemdConf) ||
		!strings.Contains(script, "chown root:root "+guestProxySystemdConf) {
		t.Fatal("systemd drop-in must be root:root 0600")
	}

	// The script fails fast on any write error.
	if !strings.HasPrefix(script, "set -euo pipefail") {
		t.Fatal("setup must fail on first error (set -euo pipefail)")
	}
}

func TestRC7GuestGlobalProxyEmptySpec(t *testing.T) {
	script, err := renderGuestGlobalProxyScript(GuestProxySpec{}, "")
	if err != nil {
		t.Fatalf("empty spec should not error: %v", err)
	}
	if script != "" {
		t.Fatalf("empty proxy URL must render no script, got %d bytes", len(script))
	}
}

func TestRC7GuestProxySpecFromURL(t *testing.T) {
	spec := guestProxySpecFromURL("http://u:p@127.0.0.1:8443")
	if spec.Host != "127.0.0.1" || spec.Port != 8443 {
		t.Fatalf("host/port parse = %q %d", spec.Host, spec.Port)
	}
	if spec.Username != "u" || spec.Password != "p" {
		t.Fatalf("credentials parse = %q %q", spec.Username, spec.Password)
	}
	if spec.HTTPURL != "http://u:p@127.0.0.1:8443" || spec.ALLURL != spec.HTTPURL {
		t.Fatal("URLs must be preserved verbatim")
	}
	// No credentials -> still usable, empty user/pass.
	plain := guestProxySpecFromURL("http://172.17.0.1:7890")
	if plain.Host != "172.17.0.1" || plain.Port != 7890 || plain.Username != "" {
		t.Fatalf("plain URL parse = %+v", plain)
	}
}

func TestRC7InstallProxyEnvWriteFailureReturnsError(t *testing.T) {
	old := runClaudeProxyRootScript
	defer func() { runClaudeProxyRootScript = old }()
	wantErr := errors.New("simulated root write denied")
	runClaudeProxyRootScript = func(distro, script string) (string, error) {
		if !strings.Contains(script, guestProxyEnvFile) {
			t.Errorf("executed script should install proxy.env")
		}
		return "permission denied", wantErr
	}
	r := &Runtime{}
	sb := NewSandbox("rc7-fail")
	err := r.InstallClaudeProxyEnvSpec(sb, rc7TestGuestSpec())
	if err == nil {
		t.Fatal("proxy install failure must be returned (not logged-and-swallowed)")
	}
	if !strings.Contains(err.Error(), "install claude proxy env") ||
		!strings.Contains(err.Error(), "simulated root write denied") {
		t.Fatalf("error should wrap the write failure, got: %v", err)
	}
}
