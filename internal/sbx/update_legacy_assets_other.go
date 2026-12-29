//go:build !windows

package sbx

func (s *Service) restoreLegacyNSISInstallerAssets(job *UpdateJobRecord) (bool, error) {
	return false, nil
}
