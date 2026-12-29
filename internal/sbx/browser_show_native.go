//go:build !darwin

package sbx

import (
	"context"
	"slices"
)

func prepareBrowserShow(ctx context.Context, sb *Sandbox, req browserLocaleRequest, pick *clientWindowID) (func() error, error) {
	views, err := browserUpdateWindows(req)
	if err != nil || len(views) == 0 {
		return nil, errBrowserShowNoWindow
	}
	return func() error {
		if pick != nil {
			if sb.ID != pick.box || sb.CreatedAt != pick.created || req.PID != pick.pid || req.Created != pick.born || !slices.Contains(views, pick.view) {
				return errBrowserShowChanged
			}
			views = []browserUpdateWindow{pick.view}
		}
		return activateBrowserWindow(ctx, req, views, pick)
	}, nil
}
