package sbx

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/leevir7777/Lee-sandbox/internal/wsl2"
)

// guestProxySpecFromURL builds a GuestProxySpec from a single authenticated
// proxy URL (legacy URL-based InstallClaudeProxyEnv entry). Host/port and
// embedded credentials are parsed so the credential helper and file ownership
// work; the URL itself is still used verbatim for HTTP/ALL_PROXY.
func guestProxySpecFromURL(raw string) GuestProxySpec {
	raw = strings.TrimSpace(raw)
	spec := GuestProxySpec{HTTPURL: raw, ALLURL: raw}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return spec
	}
	spec.Host = u.Hostname()
	if p := u.Port(); p != "" {
		if n, convErr := strconv.Atoi(p); convErr == nil {
			spec.Port = n
		}
	}
	if u.User != nil {
		spec.Username = u.User.Username()
		if pw, ok := u.User.Password(); ok {
			spec.Password = pw
		}
	}
	return spec
}

// R7-P1-12 / R7-P2-01: guest-wide proxy configuration with credential
// separation.
//
// The authenticated proxy URL lives only in the 0640 /etc/lee-sandbox/proxy.env
// (owned by root, readable by workspace). /etc/profile.d and zsh
// hooks only source that file and never contain the password. apt/npm
// need the credentialed URL and are therefore written root-managed
// owned. /etc/environment carries only the credential-free endpoint, NO_PROXY
// and BASH_ENV so non-interactive bash and PAM sessions still bootstrap.

const (
	guestProxyEnvFile       = "/etc/lee-sandbox/proxy.env"
	guestProxyAptConf       = "/etc/apt/apt.conf.d/99-lee-proxy"
	guestProxyNpmrc         = "/usr/local/etc/npmrc"
	guestProxyGitHelper     = "/usr/local/libexec/lee-sandbox/git-proxy-credential"
	guestProxySystemdConf   = "/etc/systemd/system.conf.d/99-lee-proxy.conf"
	guestProxyProfileMarker = "LEE_SANDBOX_PROXY_ENV"
)

// claudeProxyProfileStub is the only content of the profile.d hook. It sources
// the 0640 credential file; it must never contain a literal password.
const claudeProxyProfileStub = `# Managed by Lee Sandbox. Proxy credentials live in
# ` + guestProxyEnvFile + ` (mode 0640); this file only sources it.
[ -r ` + guestProxyEnvFile + ` ] && . ` + guestProxyEnvFile + `
`

// gitProxyCredentialHelper is installed 0755 and reads the credential file.
// Git invokes credential helpers for proxy authentication as well as target
// auth; the helper answers only for the configured proxy host/port.
func gitProxyCredentialHelper(proxyHost string, proxyPort int) string {
	endpoint := net.JoinHostPort(proxyHost, strconv.Itoa(proxyPort))
	return `#!/bin/sh
# Lee Sandbox git proxy credential provider. Reads the 0640 proxy.env and
# answers only for the local sandbox proxy endpoint. No secret is printed
# unless git asks for the matching host.
set -eu
[ "${1:-}" = get ] || exit 0
host=""
proto=""
while IFS= read -r line; do
	case "$line" in
	protocol=*) proto="${line#protocol=}" ;;
 host=*) host="${line#host=}" ;;
	esac
done
[ "$proto" = http ] || exit 0
[ "$host" = ` + wsl2.ShellQuote(endpoint) + ` ] || exit 0
if [ -r ` + guestProxyEnvFile + ` ]; then
	. ` + guestProxyEnvFile + `
fi
if [ -n "${LEE_PROXY_USERNAME:-}" ]; then
	printf 'username=%s\n' "$LEE_PROXY_USERNAME"
	printf 'password=%s\n' "${LEE_PROXY_PASSWORD:-}"
fi
`
}

// stripURLUserInfo removes embedded credentials from a proxy URL so the
// credential-free endpoint can be placed in world-readable config.
func stripURLUserInfo(raw string) string {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return raw
	}
	u.User = nil
	return u.String()
}

// escapeAptValue escapes a value for a double-quoted apt config string.
func escapeAptValue(v string) string {
	v = strings.ReplaceAll(v, `\`, `\\`)
	v = strings.ReplaceAll(v, `"`, `\"`)
	return v
}

// renderGuestGlobalProxyScript builds the idempotent root setup script. The
// caller (Runtime.InstallClaudeProxyEnvSpec) executes it as root and returns
// any failure so the start path can surface degraded proxy setup.
func renderGuestGlobalProxyScript(spec GuestProxySpec, credentialBody string) (string, error) {
	authURL := strings.TrimSpace(spec.HTTPURL)
	if authURL == "" {
		return "", nil
	}
	u, err := url.Parse(authURL)
	if err != nil || u.Scheme != "http" || u.Hostname() == "" || u.Hostname() != spec.Host || u.Port() != strconv.Itoa(spec.Port) || spec.Port < 1 || spec.Port > 65535 || u.RawQuery != "" || u.Fragment != "" || strings.ContainsAny(spec.Username+spec.Password+spec.Host+authURL, "\r\n\x00") {
		return "", fmt.Errorf("invalid guest proxy endpoint")
	}
	noCredURL := stripURLUserInfo(authURL)
	noProxy := "localhost,127.0.0.1,::1"

	var b strings.Builder
	b.WriteString("set -euo pipefail\numask 077\n")
	b.WriteString("install -d -m 0755 /etc/lee-sandbox /etc/apt/apt.conf.d /usr/local/etc /usr/local/libexec/lee-sandbox /etc/systemd/system.conf.d /etc/profile.d /etc/zsh\n")

	b.WriteString(renderGuestProxyEnvFile(spec, credentialBody))

	// 2) profile.d hook: source only, no embedded secret, 0644.
	b.WriteString("cat >" + ClaudeProxyProfile + " <<'LEE_SANDBOX_PROFILE_EOF'\n")
	b.WriteString(claudeProxyProfileStub)
	b.WriteString("LEE_SANDBOX_PROFILE_EOF\n")
	b.WriteString("chmod 0644 " + ClaudeProxyProfile + "\n")

	// zsh: non-login interactive shells do not read /etc/profile.d.
	b.WriteString("touch /etc/zsh/zshenv\nchmod 0644 /etc/zsh/zshenv\n")
	zshHook := "[ -f " + ClaudeProxyProfile + " ] && source " + ClaudeProxyProfile
	fmt.Fprintf(&b, "grep -qsF %s /etc/zsh/zshenv || printf '%%s\\n' %s >> /etc/zsh/zshenv\n",
		wsl2.ShellQuote(zshHook), wsl2.ShellQuote(zshHook))

	// /etc/profile top source for login bash (idempotent marker block).
	b.WriteString("if [ -f /etc/profile ] && ! grep -qsF '" + guestProxyProfileMarker + "_BEGIN' /etc/profile; then\n")
	b.WriteString("  tmp=$(mktemp)\n")
	b.WriteString("  {\n")
	b.WriteString("    printf '%s\\n' '# " + guestProxyProfileMarker + "_BEGIN'\n")
	fmt.Fprintf(&b, "    printf '%%s\\n' %s\n", wsl2.ShellQuote("[ -r "+guestProxyEnvFile+" ] && . "+guestProxyEnvFile))
	b.WriteString("    printf '%s\\n' '# " + guestProxyProfileMarker + "_END'\n")
	b.WriteString("    cat /etc/profile\n")
	b.WriteString("  } > \"$tmp\" && mv \"$tmp\" /etc/profile\n")
	b.WriteString("fi\n")
	b.WriteString("chmod 0644 /etc/profile\n")

	// 3) /etc/environment: credential-free endpoint, NO_PROXY and BASH_ENV.
	// Preserve locale lines managed by ApplyLocaleTimezone.
	b.WriteString("if [ -f /etc/environment ]; then\n")
	b.WriteString("  grep -vE '^(export[[:space:]]+)?(BASH_ENV|LEE_PROXY_HOST|LEE_PROXY_PORT|HTTP_PROXY|HTTPS_PROXY|ALL_PROXY|NO_PROXY|http_proxy|https_proxy|all_proxy|no_proxy)=' /etc/environment > /etc/environment.lee.tmp || true\n")
	b.WriteString("  mv /etc/environment.lee.tmp /etc/environment\n")
	b.WriteString("fi\n")
	b.WriteString("cat >>/etc/environment <<'LEE_SANDBOX_ENV_EOF'\n")
	b.WriteString("BASH_ENV=" + guestProxyEnvFile + "\n")
	b.WriteString("HTTP_PROXY=" + noCredURL + "\n")
	b.WriteString("HTTPS_PROXY=" + noCredURL + "\n")
	b.WriteString("ALL_PROXY=" + noCredURL + "\n")
	b.WriteString("NO_PROXY=" + noProxy + "\n")
	b.WriteString("LEE_PROXY_HOST=" + spec.Host + "\n")
	fmt.Fprintf(&b, "LEE_PROXY_PORT=%d\n", spec.Port)
	b.WriteString("LEE_SANDBOX_ENV_EOF\n")
	b.WriteString("chmod 0644 /etc/environment\n")

	// 4) apt: root-only config with the authenticated URL.
	b.WriteString("cat >" + guestProxyAptConf + " <<'LEE_SANDBOX_APT_EOF'\n")
	fmt.Fprintf(&b, "Acquire::http::Proxy \"%s\";\n", escapeAptValue(authURL))
	fmt.Fprintf(&b, "Acquire::https::Proxy \"%s\";\n", escapeAptValue(authURL))
	b.WriteString("LEE_SANDBOX_APT_EOF\n")
	b.WriteString("chmod 0600 " + guestProxyAptConf + "\n")
	b.WriteString("chown root:root " + guestProxyAptConf + "\n")

	// 5) git system config: credential-free URL; auth via the 0755 helper
	// that reads the 0640 proxy.env. New files are readable by workspace.
	b.WriteString("cat >" + guestProxyGitHelper + " <<'LEE_SANDBOX_GIT_HELPER_EOF'\n")
	b.WriteString(gitProxyCredentialHelper(spec.Host, spec.Port))
	b.WriteString("LEE_SANDBOX_GIT_HELPER_EOF\n")
	b.WriteString("chmod 0755 " + guestProxyGitHelper + "\n")
	b.WriteString("if command -v git >/dev/null 2>&1; then\n")
	b.WriteString(`  # With the enclosing umask 077, Git creates a root-only /etc/gitconfig.
  # Rebuild only Lee's exact generated file. Never widen another private file,
  # even if it also contains our proxy entries or includes a private comment.
  cfg=/etc/gitconfig
  if [ -L "$cfg" ] || { [ -e "$cfg" ] && [ ! -f "$cfg" ]; }; then
    echo "Unsupported Git system config path" >&2
    exit 1
  fi
  if [ ! -e "$cfg" ]; then
    install -o root -g workspace -m 0640 /dev/null "$cfg"
  elif ! runuser -u workspace -- test -r "$cfg"; then
    test "$(stat -c '%u:%h' "$cfg")" = '0:1'
    tmpgit=$(mktemp /etc/.lee-git-XXXXXXXX)
    trap 'rm -f -- "$tmpgit" "$tmpgit.lock"' EXIT
    endpoint=$(git config --no-includes --file "$cfg" --get http.proxy)
    [[ "$endpoint" =~ ^http://([A-Za-z0-9._-]+|\[[a-fA-F0-9:]+\]):[0-9]+/?$ ]] || exit 1
    git config --file "$tmpgit" http.proxy "$endpoint"
    git config --file "$tmpgit" https.proxy "$endpoint"
    while IFS= read -r key; do
      [[ "$key" =~ ^credential\.http://([A-Za-z0-9._-]+|\[[a-fA-F0-9:]+\]):[0-9]+/?\.helper$ ]] || exit 1
      git config --file "$tmpgit" "$key" /usr/local/libexec/lee-sandbox/git-proxy-credential
    done < <(git config --no-includes --file "$cfg" --name-only --get-regexp '^credential\..*\.helper$')
    cmp -s "$tmpgit" "$cfg" || { echo "Private Git settings left unchanged" >&2; exit 1; }
    chown root:workspace "$tmpgit"
    chmod 0640 "$tmpgit"
    mv -fT "$tmpgit" "$cfg"
    trap - EXIT
  fi
  # git config atomically replaces the inode and drops its group. Prepare
  # all entries away from the active path and preserve its original mode.
  tmpgit=$(mktemp /etc/.lee-git-XXXXXXXX)
  trap 'rm -f -- "$tmpgit" "$tmpgit.lock"' EXIT
  cp -- "$cfg" "$tmpgit"
  (
  export GIT_CONFIG_SYSTEM="$tmpgit"
`)
	fmt.Fprintf(&b, "  git config --system http.proxy %s\n", wsl2.ShellQuote(noCredURL))
	fmt.Fprintf(&b, "  git config --system https.proxy %s\n", wsl2.ShellQuote(noCredURL))
	fmt.Fprintf(&b, "  git config --system --replace-all %s %s\n", wsl2.ShellQuote("credential."+noCredURL+".helper"), wsl2.ShellQuote(guestProxyGitHelper))
	b.WriteString(`  )
  chown --reference="$cfg" "$tmpgit"
  chmod --reference="$cfg" "$tmpgit"
  mv -fT "$tmpgit" "$cfg"
  trap - EXIT
  runuser -u workspace -- git config --system --get http.proxy >/dev/null
`)
	b.WriteString("fi\n")

	// 6) npm global npmrc: credentialed URL, 0640 managed by root so both
	// the workspace user and root can read it.
	b.WriteString("cat >" + guestProxyNpmrc + " <<'LEE_SANDBOX_NPM_EOF'\n")
	b.WriteString("proxy=" + authURL + "\n")
	b.WriteString("https-proxy=" + authURL + "\n")
	b.WriteString("LEE_SANDBOX_NPM_EOF\n")
	b.WriteString("chmod 0640 " + guestProxyNpmrc + "\n")
	b.WriteString("chown root:workspace " + guestProxyNpmrc + "\n")

	// 7) Do not distribute secrets to unrelated services via DefaultEnvironment.
	b.WriteString("mkdir -p /etc/systemd/system.conf.d\n")
	b.WriteString("cat >" + guestProxySystemdConf + " <<'LEE_SANDBOX_SYSTEMD_EOF'\n")
	b.WriteString("[Manager]\n")
	fmt.Fprintf(&b, "DefaultEnvironment=\"HTTP_PROXY=%s\" \"HTTPS_PROXY=%s\" \"ALL_PROXY=%s\" \"NO_PROXY=%s\"\n",
		escapeAptValue(noCredURL), escapeAptValue(noCredURL), escapeAptValue(noCredURL), noProxy)
	b.WriteString("LEE_SANDBOX_SYSTEMD_EOF\n")
	b.WriteString("chmod 0600 " + guestProxySystemdConf + "\n")
	b.WriteString("chown root:root " + guestProxySystemdConf + "\n")
	b.WriteString("systemctl daemon-reexec\n")

	return b.String(), nil
}

func renderGuestProxyEnvFile(spec GuestProxySpec, credentialBody string) string {
	var b strings.Builder
	// Root login shells source this file. Never source workspace-writable content as root.
	b.WriteString("tmpenv=$(mktemp /etc/lee-sandbox/.proxy-XXXXXXXX)\ntrap 'rm -f -- \"$tmpenv\"' EXIT\n")
	b.WriteString("cat >" + "$tmpenv" + " <<'LEE_SANDBOX_PROXY_ENV_EOF'\n")
	b.WriteString(credentialBody)
	if !strings.HasSuffix(credentialBody, "\n") {
		b.WriteString("\n")
	}
	fmt.Fprintf(&b, "export LEE_PROXY_USERNAME=%s\n", wsl2.ShellQuote(spec.Username))
	fmt.Fprintf(&b, "export LEE_PROXY_PASSWORD=%s\n", wsl2.ShellQuote(spec.Password))
	fmt.Fprintf(&b, "export LEE_PROXY_HOST=%s\n", wsl2.ShellQuote(spec.Host))
	fmt.Fprintf(&b, "export LEE_PROXY_PORT=%d\n", spec.Port)
	b.WriteString("LEE_SANDBOX_PROXY_ENV_EOF\n")
	b.WriteString("chown root:workspace $tmpenv\nchmod 0640 $tmpenv\nmv -fT $tmpenv " + guestProxyEnvFile + "\ntrap - EXIT\n")
	return b.String()
}
