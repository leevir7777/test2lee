//go:build !windows && !darwin

package claudeinject

func auditOfficial(*DesktopInstall, *InstallAudit) {}
func checkOriginalDirectory(string) (bool, error)  { return false, nil }
func originalDirectory(string) bool                { return false }

func (i *DesktopInstall) HoldOfficialFiles() (func(), error) {
	return func() {}, nil
}
