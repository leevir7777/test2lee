//go:build !darwin

package wsl2

import "os/exec"

func boundLimaShell(*exec.Cmd) {}
