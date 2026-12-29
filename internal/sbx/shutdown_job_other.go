//go:build !windows

package sbx

import (
	"context"
	"os/exec"
)

func (s *Service) resumeClientJobs()                          {}
func startManagedClient(cmd *exec.Cmd, profile string) error  { return cmd.Start() }
func waitClientJob(ctx context.Context, profile string) error { return ctx.Err() }
