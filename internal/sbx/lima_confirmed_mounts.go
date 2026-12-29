package sbx

import "encoding/json"

// Called under the sandbox operation lock after the final post-confirmation
// identity check. Only this selection is authoritative. Do not resolve an
// older grant's pathname again: it could now be a different directory or link.
func (s *Service) replaceConfirmedArmMounts(id string, clean []DirMount) error {
	if id == "" {
		return ErrInvalid
	}
	next := make([]DirMount, len(clean))
	grants := make([]mountGrant, len(clean))
	for i, m := range clean {
		if !limaSourceMatches(m, m.RealSource, m.SourceID) || m.GuestPath == "" {
			return ErrInvalid
		}
		g := mountGrant{ID: randomHex(16), SandboxID: id, Root: m.HostPath, RealRoot: m.RealSource, CreatedAt: now()}
		m.GrantID = g.ID
		next[i], grants[i] = m, g
	}
	mounts, err := json.Marshal(next)
	if err != nil {
		return err
	}
	roots, err := json.Marshal(grants)
	if err != nil {
		return err
	}
	if err = s.Store.SetSettingsAtomic(map[string]string{
		mountsKey + id:                string(mounts),
		directoryGrantsSettingKey(id): string(roots),
	}); err != nil {
		return err
	}
	copy(clean, next)
	return nil
}
