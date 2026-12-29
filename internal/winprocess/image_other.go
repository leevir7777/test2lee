//go:build !windows

package winprocess

import "context"

// Claude Desktop repair only applies to the Windows installation.
func ClaudeImages(context.Context) ([]Image, error) { return nil, nil }
