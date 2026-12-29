//go:build !darwin

package sbx

func macBrowserPath(string) string                  { return "" }
func installedMacBrowsers() ([]EngineChoice, error) { return nil, ErrInvalid }
