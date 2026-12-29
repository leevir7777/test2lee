//go:build !windows

package claudeinject

func registeredDesktopPackages(string) ([]desktopPackage, bool, error) {
	return nil, false, nil
}
