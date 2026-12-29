//go:build !windows && !darwin

package sbx

import "context"

func verifyBrowserProfileVacant(context.Context, string, string) error { return nil }
