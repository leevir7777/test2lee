//go:build !darwin || !arm64

package sbx

import "context"

func confirmArmBrowserWindow(context.Context, *browserControl) error { return nil }
