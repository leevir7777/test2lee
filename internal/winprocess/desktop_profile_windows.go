//go:build windows

package winprocess

import (
	"context"
	"path/filepath"
	"strings"
)

// Limit the provider query to this sandbox's managed profile, including old
// installations no longer selected by the launcher. Do not fetch other CLI
// arguments. Missing fields prevent an absence assertion.
func desktopProfileQuery(profile string) (string, error) {
	clean := filepath.Clean(profile)
	parent := filepath.Dir(clean)
	if !filepath.IsAbs(clean) || strings.ContainsAny(clean, "\"\r\n\x00") ||
		filepath.Base(clean) != "user-data" || filepath.Base(parent) != "claude-desktop-managed" {
		return "", errIdentity
	}
	id := filepath.Base(filepath.Dir(parent))
	if id == "." || id == "" || strings.ContainsAny(id, "/\\:") {
		return "", errIdentity
	}
	// The application can supply either Windows separator. The caller
	// checks the full argument exactly after this narrow provider filter.
	id = strings.NewReplacer("[", "[[]", "%", "[%]", "_", "[_]").Replace(id)
	return commandFields + `Name="Claude.exe" AND (CommandLine IS NULL OR CommandLine="" OR CommandLine LIKE "%user-data-dir%` + id + `%claude-desktop-managed%user-data%")`, nil
}

func ManagedDesktopCommands(ctx context.Context, profile string) ([]Command, error) {
	stmt, err := desktopProfileQuery(profile)
	if err != nil {
		return nil, err
	}
	rows, err := query[Command](ctx, stmt)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		if row.ProcessId == 0 || !filepath.IsAbs(row.ExecutablePath) || !strings.EqualFold(filepath.Base(row.ExecutablePath), "claude.exe") || strings.TrimSpace(row.CommandLine) == "" {
			return nil, errIdentity
		}
	}
	return rows, nil
}
