//go:build !windows

package claudeinject

import "errors"

func ImportOfficialMSIX(string) (*DesktopImportReceipt, error) {
	return nil, errors.New("本地 Claude Desktop MSIX 导入仅支持 Windows")
}

func ImportManagedMSIX(source string) (*DesktopImportReceipt, error) {
	return ImportOfficialMSIX(source)
}
