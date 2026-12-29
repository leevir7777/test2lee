//go:build !windows

package sbx

import (
	"os"
	"os/exec"
)

func protectLoginFile(f *os.File) error { return f.Chmod(0600) }
func newLoginConsole(c *exec.Cmd)       {}
func terminalSSHBinary() (string, error) {
	if usesLima {
		return "/usr/bin/ssh", nil
	}
	return exec.LookPath("ssh")
}
