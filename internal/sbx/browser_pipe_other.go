//go:build !windows

package sbx

import (
	"os"
	"os/exec"
)

func inheritBrowserPipe(cmd *exec.Cmd, read, write *os.File) (string, error) {
	cmd.ExtraFiles = []*os.File{read, write}
	return "", nil
}
