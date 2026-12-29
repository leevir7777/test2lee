package sbx

import (
	"regexp"
	"strings"
)

// Validate the complete value here, including a possible glibc modifier.
// Settings, sandbox creation and defaults must accept exactly the same input.
var localeRe = regexp.MustCompile(`^([a-zA-Z]{2,3})(?:[_-]([a-zA-Z]{2,3}))?(?:\.[uU][tT][fF]-?8)?(@[a-zA-Z0-9_.-]+)?$`)

// normalizeLocale accepts the common glibc and short forms and returns the
// canonical UTF-8 locale name used by the guest and settings API.
func normalizeLocale(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	if strings.EqualFold(s, "C") || strings.EqualFold(s, "C.utf8") || strings.EqualFold(s, "C.UTF-8") {
		return "C.UTF-8", true
	}

	parts := localeRe.FindStringSubmatch(s)
	if parts == nil {
		return "", false
	}
	base := strings.ToLower(parts[1])
	if parts[2] != "" {
		base += "_" + strings.ToUpper(parts[2])
	}
	return base + ".UTF-8" + parts[3], true
}

// localeBase returns the language[_TERRITORY] portion of a canonical locale.
func localeBase(full string) string {
	base, _, _ := strings.Cut(full, ".")
	if at := strings.IndexByte(base, '@'); at >= 0 {
		base = base[:at]
	}
	return base
}

// localeLanguageShort returns the two/three-letter language code.
func localeLanguageShort(locale string) string {
	full, ok := normalizeLocale(locale)
	if !ok {
		return ""
	}
	base := localeBase(full)
	lang, _, _ := strings.Cut(base, "_")
	return lang
}

// languageListForLocale renders GNU gettext's LANGUAGE list. A territory-bearing
// locale uses the explicit base first (for example zh_CN:zh); C uses C.
func languageListForLocale(full string) string {
	base := localeBase(full)
	lang, _, _ := strings.Cut(base, "_")
	if lang == "" || strings.EqualFold(lang, "C") {
		return "C"
	}
	if strings.Contains(base, "_") {
		return base + ":" + lang
	}
	return lang
}

// localeParts returns canonical full locale, base, gettext LANGUAGE list and
// validity. The second return keeps the historical "lang" position used by
// existing callers; it is the canonical full locale.
func localeParts(locale string) (full, lang, languageList string, ok bool) {
	full, ok = normalizeLocale(locale)
	if !ok {
		return "", "", "", false
	}
	return full, full, languageListForLocale(full), true
}
