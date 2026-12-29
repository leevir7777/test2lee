package sbx

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

// The existing opt-in harness checks its disposable distro, directory names
// and marker. No editor, terminal window or user files are opened.
func TestWorkspace27WSL(t *testing.T) {
	s, sb := r34Sandbox(t)
	ctx, cancel := context.WithTimeout(t.Context(), 35*time.Second)
	defer cancel()
	const marker = "/workspace/.lee-disposable"
	if err := s.requireWorkspaceDirectory(ctx, sb, "/workspace"); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{marker, marker + "/missing", "/workspace/../etc"} {
		if err := s.requireWorkspaceDirectory(ctx, sb, invalid); !errors.Is(err, ErrInvalid) || ctx.Err() != nil {
			t.Fatalf("non-directory accepted or guest unavailable: %v", err)
		}
	}
	name, err := s.HostPathFor(ctx, sb.ID, marker)
	if err != nil || filepath.Base(name) != ".lee-disposable" {
		t.Fatalf("known regular file missing from editor path: %v", err)
	}
	t.Log("A11 guest workspace accepted, file and invalid directories rejected, editor UNC file preserved")
}
