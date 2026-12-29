//go:build !windows && !darwin

package sbx

import "context"

// The original signed Windows Desktop uses a host-side user-data directory.
func (s *Service) guardDesktopDelete(ctx context.Context, id string) error { return nil }
