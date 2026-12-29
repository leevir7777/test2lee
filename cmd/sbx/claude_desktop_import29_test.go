package main

import (
	"strings"
	"testing"
)

func TestClaudeDesktopImport29CLI(t *testing.T) {
	for _, args := range [][]string{
		{"--import-msix"}, {"--import-msix="}, {"--import-msix", "--json"},
		{"--import-msix=a.msix", "--import-msix=b.msix"},
		{"--audit", "--import-msix", "local.msix"}, {"--import-msix", "local.msix", "sandbox"},
		{"--force-stop", "--import-msix=a.msix"}, {"--import-msix=a.msix", "--revert"},
		{"--repair-legacy", "--import-msix=a.msix"}, {"--import-msix=a.msix", "--dry-run"},
		{"--backup-root=", "--import-msix=a.msix"},
	} {
		if _, handled, err := runClaudeDesktopMaintenance(args); !handled || err == nil || !strings.Contains(err.Error(), "--import-msix") {
			t.Errorf("ambiguous input %v", args)
		}
	}
	if _, handled, err := runClaudeDesktopMaintenance([]string{"--help"}); !handled || err != nil {
		t.Fatal("missing maintenance help")
	}
}
