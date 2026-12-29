//go:build !darwin

package sbx

func revealBrowserInstance(browserLocaleRequest) {}

func macBrowserPath(string) string                  { return "" }
func installedMacBrowsers() ([]EngineChoice, error) { return nil, ErrInvalid }
