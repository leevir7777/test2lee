//go:build windows

package winprocess

import (
	"strings"
	"testing"
)

func TestDesktopProfile31ProviderScope(t *testing.T) {
	query, err := desktopProfileQuery(`C:\fixture\sbx_a%b\claude-desktop-managed\user-data`)
	if err != nil || !strings.Contains(query, `Name="Claude.exe"`) || !strings.Contains(query, "sbx[_]a[%]b%claude-desktop-managed%user-data") ||
		!strings.Contains(query, "CommandLine IS NULL") || strings.Contains(query, "fixture") {
		t.Fatal("command inventory scope or literal escaping changed")
	}
	for _, path := range []string{`relative\sbx-x\claude-desktop-managed\user-data`, `C:\tmp\sbx-x\other\user-data`, `C:\tmp\sbx-x\claude-desktop-managed\roaming`, `C:\tmp\s"b\claude-desktop-managed\user-data`} {
		if _, err := desktopProfileQuery(path); err == nil {
			t.Fatal("unsafe profile filter accepted")
		}
	}
}
