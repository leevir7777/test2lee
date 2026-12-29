package sbx

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/wsl2"
)

// A single user-owned, one-shot command document avoids AppleScript, shell
// interpolation of paths, and requests for Automation or Accessibility.
func limaTerminalScript(binary string, args, env []string) (string, error) {
	if !filepath.IsAbs(binary) {
		return "", ErrInvalid
	}
	var b strings.Builder
	b.WriteString("#!/bin/sh\n/bin/rm -f -- \"$0\" || exit 1\nexec /usr/bin/env -i")
	argv := append(append(append([]string{}, env...), binary), args...)
	for _, a := range argv {
		if strings.ContainsAny(a, "\x00\r\n") {
			return "", ErrInvalid
		}
		b.WriteByte(' ')
		b.WriteString(shQuote(a))
	}
	b.WriteByte('\n')
	return b.String(), nil
}
func (s *Service) launchLimaTerminal(sb *Sandbox, name string, args []string) error {
	if s.launchDisabled || s.runtime == nil || sb == nil || sb.Status != StatusRunning {
		return ErrDesktopRequired
	}
	if _, err := s.runtime.limaPlacement(sb); err != nil {
		return err
	}
	var env []string
	if name == "wsl.exe" {
		if len(args) < 4 || args[0] != "-d" || args[1] != sb.DistroName() || args[2] != "-u" || args[3] != WorkspaceUser {
			return ErrInvalid
		}
		cmd, err := wsl2.LimaGuestCommand(context.Background(), true, args...)
		if err != nil {
			return err
		}
		name = cmd.Path
		args = cmd.Args[1:]
		env = cmd.Env
	} else if name == "/usr/bin/ssh" {
		userHome, e := os.UserHomeDir()
		if e != nil {
			return e
		}
		env = []string{"HOME=" + userHome, "PATH=/usr/bin:/bin", "LANG=en_US.UTF-8", "TERM=xterm-256color"}
	} else {
		return ErrInvalid
	}
	return s.openLimaTerminal(sb, name, args, env)
}

func darwinListenerPID(port int) int {
	if port <= 0 || port > 65535 {
		return 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/sbin/lsof", "-nP", "-iTCP:"+strconv.Itoa(port), "-sTCP:LISTEN", "-Fpn").Output()
	if err != nil {
		return 0
	}
	return parseDarwinListener(out, port)
}
func parseDarwinListener(data []byte, port int) int {
	if port <= 0 || port > 65535 {
		return 0
	}
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	owner := 0
	seen := false
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line == "" {
			return 0
		}
		switch line[0] {
		case 'p':
			p, e := strconv.Atoi(line[1:])
			if e != nil || p < 1 || owner != 0 && p != owner {
				return 0
			}
			owner = p
		case 'n':
			if owner == 0 || line[1:] != addr {
				return 0
			}
			seen = true
		case 'f': // lsof can include the file descriptor field implicitly.
		default:
			return 0
		}
	}
	if !seen {
		return 0
	}
	return owner
}
