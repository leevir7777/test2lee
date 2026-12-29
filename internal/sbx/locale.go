package sbx

// locale.go applies a sandbox's timezone and locale to the running guest
// (WSL2 distribution) so that date/time, Claude Code and GUI programs inside
// the sandbox agree with the chosen country.

import (
	"context"
	"fmt"
	"strings"
)

// effectiveLocale returns a normalized locale, using the product default for
// empty values. Invalid non-empty values are retained for the caller to report;
// shell quoting still protects the generated export line.
func effectiveLocale(sb *Sandbox) string {
	if sb == nil {
		return DefaultLocale
	}
	raw := strings.TrimSpace(sb.Locale)
	if raw == "" {
		return DefaultLocale
	}
	if normalized, ok := normalizeLocale(raw); ok {
		return normalized
	}
	return raw
}

// effectiveTimezone maps Windows timezone IDs and falls back to the product
// default when the sandbox has no explicit timezone.
func effectiveTimezone(sb *Sandbox) string {
	if sb == nil {
		return DefaultTimezone
	}
	raw := strings.TrimSpace(sb.Timezone)
	if raw == "" {
		return DefaultTimezone
	}
	if mapped, ok := WindowsTimezoneToIANA(raw); ok {
		return mapped
	}
	return raw
}

// guestLocaleEnvironment is the explicit non-login environment injected into
// guest commands. It never mutates the host process environment.
func guestLocaleEnvironment(sb *Sandbox) map[string]string {
	full := effectiveLocale(sb)
	tz := effectiveTimezone(sb)
	language := languageListForLocale(full)
	if language == "" {
		language = full
	}
	return map[string]string{
		"LANG":     full,
		"LC_ALL":   full,
		"LANGUAGE": language,
		"TZ":       tz,
	}
}

// guestLocaleExportPrefix renders safe shell exports for a non-interactive
// `bash -s` channel. The prefix is prepended to the caller's original script
// so the script remains the final command sequence.
func guestLocaleExportPrefix(sb *Sandbox) string {
	env := guestLocaleEnvironment(sb)
	keys := []string{"LANG", "LC_ALL", "LANGUAGE", "TZ"}
	var b strings.Builder
	for _, key := range keys {
		fmt.Fprintf(&b, "export %s=%s\n", key, shQuote(env[key]))
	}
	return b.String()
}

func wrapGuestLocaleScript(sb *Sandbox, script string) string {
	return guestLocaleExportPrefix(sb) + script
}

func guestExecEnvArgs(sb *Sandbox, args []string) []string {
	if len(args) == 0 {
		return args
	}
	env := guestLocaleEnvironment(sb)
	out := make([]string, 0, len(args)+8)
	out = append(out, "env")
	for _, key := range []string{"LANG", "LC_ALL", "LANGUAGE", "TZ"} {
		out = append(out, key+"="+env[key])
	}
	return append(out, args...)
}

// applyLocaleTimezoneScript builds the fail-closed guest setup script. It
// writes locale.gen, generates/defines the locale, verifies that glibc can
// actually use it, and updates /etc/localtime. localedef and locale-gen
// failures are not swallowed.
func applyLocaleTimezoneScript(full, base, tz string) string {
	var b strings.Builder
	b.WriteString("set -euo pipefail\n")

	if tz != "" {
		zonePath := "/usr/share/zoneinfo/" + tz
		fmt.Fprintf(&b, "if [ ! -f %s ]; then echo \"missing timezone data: %s\" >&2; exit 1; fi\n",
			shQuote(zonePath), shQuote(tz))
		b.WriteString("install -d -m 0755 /etc\n")
		fmt.Fprintf(&b, "ln -sfn %s /etc/localtime\n", shQuote(zonePath))
		fmt.Fprintf(&b, "printf '%%s\\n' %s > /etc/timezone\n", shQuote(tz))
	}

	language := languageListForLocale(full)
	b.WriteString("mkdir -p /etc/profile.d\n")
	fmt.Fprintf(&b, `cat > /etc/profile.d/00-lee-sandbox-locale.sh <<'EOF'
export LANG=%s
export LC_ALL=%s
export LANGUAGE=%s
[ -n %s ] && export TZ=%s
EOF
chmod 644 /etc/profile.d/00-lee-sandbox-locale.sh
`, shQuote(full), shQuote(full), shQuote(language), shQuote(tz), shQuote(tz))

	b.WriteString("if [ -f /etc/environment ]; then\n")
	b.WriteString("  grep -vE '^(export[[:space:]]+)?(LANG|LC_ALL|LANGUAGE|TZ)=' /etc/environment > /etc/environment.lee.tmp || true\n")
	b.WriteString("  mv /etc/environment.lee.tmp /etc/environment\n")
	b.WriteString("fi\n")
	fmt.Fprintf(&b, "printf 'LANG=%s\\nLC_ALL=%s\\nLANGUAGE=%s\\n' >> /etc/environment\n", full, full, language)
	if tz != "" {
		fmt.Fprintf(&b, "printf 'TZ=%s\\n' >> /etc/environment\n", tz)
	}
	fmt.Fprintf(&b, "printf 'LANG=%s\\nLC_ALL=%s\\n' > /etc/default/locale\n", full, full)
	fmt.Fprintf(&b, "printf 'LANG=%s\\nLC_ALL=%s\\nLANGUAGE=%s\\n' > /etc/locale.conf\n", full, full, language)
	b.WriteString("if [ -f /etc/zsh/zshenv ]; then grep -q '00-lee-sandbox-locale.sh' /etc/zsh/zshenv || printf '. /etc/profile.d/00-lee-sandbox-locale.sh\\n' >> /etc/zsh/zshenv; fi\n")
	b.WriteString("if [ -w /home/workspace ]; then\n")
	b.WriteString("  grep -q '00-lee-sandbox-locale.sh' /home/workspace/.bashrc 2>/dev/null || printf '. /etc/profile.d/00-lee-sandbox-locale.sh\\n' >> /home/workspace/.bashrc\n")
	b.WriteString("  grep -q '00-lee-sandbox-locale.sh' /home/workspace/.zshenv 2>/dev/null || printf '. /etc/profile.d/00-lee-sandbox-locale.sh\\n' >> /home/workspace/.zshenv\n")
	b.WriteString("  chown workspace:workspace /home/workspace/.bashrc /home/workspace/.zshenv 2>/dev/null || true\n")
	b.WriteString("fi\n")

	// Locale generation is best-effort before localedef: a minimal image may
	// not ship locale-gen, while localedef can still build the requested
	// locale. The localedef and availability checks below are authoritative
	// and must fail the script.
	b.WriteString("touch /etc/locale.gen\n")
	fmt.Fprintf(&b, "if ! grep -Eq '^[[:space:]]*%s([.@/]|$)' /etc/locale.gen; then printf '%%s\\n' %s >> /etc/locale.gen; fi\n",
		regexpQuoteShellPattern(base), shQuote(full))
	b.WriteString("if command -v locale-gen >/dev/null 2>&1; then\n")
	fmt.Fprintf(&b, "  locale-gen %s || echo 'warning: locale-gen failed; localedef will be tried' >&2\n", shQuote(full))
	b.WriteString("fi\n")
	b.WriteString("locale_norm=$(printf '%s' " + shQuote(full) + " | tr 'A-Z' 'a-z' | tr -d '-')\n")
	b.WriteString("if ! locale -a 2>/dev/null | tr 'A-Z' 'a-z' | tr -d '-' | grep -Fx \"$locale_norm\" >/dev/null; then\n")
	fmt.Fprintf(&b, "  localedef -i %s -f UTF-8 %s\n", shQuote(base), shQuote(full))
	b.WriteString("fi\n")
	b.WriteString("if ! locale -a 2>/dev/null | tr 'A-Z' 'a-z' | tr -d '-' | grep -Fx \"$locale_norm\" >/dev/null; then\n")
	fmt.Fprintf(&b, "  echo \"locale %s was generated but is not listed by locale -a\" >&2\n", full)
	b.WriteString("  exit 1\n")
	b.WriteString("fi\n")
	b.WriteString("if command -v python3 >/dev/null 2>&1; then\n")
	b.WriteString("  LC_ALL=" + shQuote(full) + " python3 -c 'import locale,sys; locale.setlocale(locale.LC_ALL, sys.argv[1])' " + shQuote(full) + "\n")
	b.WriteString("else\n")
	b.WriteString("  LC_ALL=" + shQuote(full) + " locale charmap >/dev/null\n")
	b.WriteString("fi\n")

	if tz != "" {
		fmt.Fprintf(&b, "systemctl set-environment TZ=%s 2>/dev/null || true\n", shQuote(tz))
	}
	fmt.Fprintf(&b, "systemctl set-environment LANG=%s LC_ALL=%s LANGUAGE=%s 2>/dev/null || true\n",
		shQuote(full), shQuote(full), shQuote(language))
	return b.String()
}

// regexpQuoteShellPattern escapes the locale base for use in an ERE grep
// pattern. Locale names are restricted to [A-Za-z0-9_], but keep this explicit.
func regexpQuoteShellPattern(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '.', '+', '*', '?', '(', ')', '[', ']', '{', '}', '|', '^', '$', '\\':
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// ApplyLocaleTimezone writes /etc/localtime, /etc/timezone, locale files and
// shell profiles inside the running guest. It is idempotent and safe to call
// on every start and on every settings save. A locale generation or
// verification failure is returned instead of being logged and ignored.
func (r *Runtime) ApplyLocaleTimezone(sb *Sandbox) error {
	return r.applyLocaleTimezoneContext(context.Background(), sb)
}

func (r *Runtime) applyLocaleTimezoneContext(ctx context.Context, sb *Sandbox) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if r == nil || sb == nil {
		return nil
	}
	full := effectiveLocale(sb)
	tz := effectiveTimezone(sb)
	if _, ok := normalizeLocale(full); !ok {
		return fmt.Errorf("应用语言/时区失败：语言区域 %q 无效", full)
	}
	if _, err := NormalizeTimezone(tz); err != nil {
		return fmt.Errorf("应用语言/时区失败：%w", err)
	}
	base := localeBase(full)
	script := applyLocaleTimezoneScript(full, base, tz)
	// Upgrade the old Chinese-only login notice when settings are changed
	// while a sandbox is running, without reinstalling sshd or touching keys.
	if loginIdentifier.MatchString(sb.ID) {
		script += "if [ -f /etc/profile.d/lee-sandbox.sh ] && grep -Fq 'LEE_SSH_WELCOME' /etc/profile.d/lee-sandbox.sh; then\n" +
			installSSHWelcome(sb.ID) + "fi\n"
	}
	if usesLima && r.limaService != nil {
		_, err := (limaBootstrap{r: r, sb: sb}).step(ctx, "应用语言和时区", script, 90)
		return err
	}
	out, err := r.RootExec(sb, script)
	if err != nil {
		return fmt.Errorf("应用语言/时区失败：%v: %s", err, strings.TrimSpace(out))
	}
	return nil
}

// LocaleToLangTag maps a guest locale (en_US.UTF-8) to a BCP-47 tag (en-US).
func LocaleToLangTag(locale string) string {
	full, ok := normalizeLocale(locale)
	if !ok {
		return "en-US"
	}
	base := localeBase(full)
	switch base {
	case "C", "en": // C is a POSIX locale, never a Chromium UI language.
		return "en-US"
	case "zh":
		return "zh-CN"
	case "ja":
		return "ja-JP"
	}
	return strings.ReplaceAll(base, "_", "-")
}

// applySandboxLocaleLive updates the running guest. Browser startup has a
// separate result so a failed restart cannot be reported as a successful one.
func (s *Service) applySandboxLocaleLive(sb *Sandbox, log func(string)) error {
	if log == nil {
		log = func(string) {}
	}
	if s.runtime == nil || sb == nil || sb.Status != StatusRunning {
		return nil
	}
	if err := s.runtime.ApplyLocaleTimezone(sb); err != nil {
		log("语言/时区写入沙箱失败（下次启动会重试）：" + err.Error())
		return err
	}
	log(fmt.Sprintf("语言/时区已应用到 WSL：LANG=%s · TZ=%s", sb.Locale, sb.Timezone))
	return nil
}

// A settings save does not authorize closing the user's tabs. Report whether
// the browser needs a manual restart; launch will read the saved settings.
func (s *Service) refreshBrowserLocale(sb *Sandbox, log func(string)) string {
	if log == nil {
		log = func(string) {}
	}
	status, err := s.BrowserStatusFor(sb.ID)
	switch {
	case err != nil || status.Unknown || status.Pending || status.Closing:
		log("无法确认浏览器状态，请检查后手动重开此沙箱的浏览器")
		return "retry"
	case status.Open:
		log("已保留当前浏览器窗口，请先保存工作并关闭此沙箱的所有浏览器窗口，再从 Lee Sandbox 打开浏览器以应用新语言和时区")
		return "reopen_required"
	default:
		log("浏览器下次打开时使用新的语言和时区")
		return "next_open"
	}
}
