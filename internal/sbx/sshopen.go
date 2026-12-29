package sbx

import (
	"errors"
	"os/exec"
	"runtime"
	"strings"
)

// OpenSSHTerminal opens a terminal window on the host that runs ssh into the
// sandbox, handing ssh the synced host keys whose private key exists on this
// machine so a sandbox with synced keys is entered without a password prompt.
func (s *Service) OpenSSHTerminal(id string) (SSHAccessConfig, error) {
	return s.OpenLoginTerminal(id, "workspace")
}
func (s *Service) OpenLoginTerminal(id, user string) (SSHAccessConfig, error) {
	return s.prepareTerminalLogin(id, user)
}

// launchTerminal opens a visible terminal window running name with args.
func (s *Service) launchTerminal(sb *Sandbox, label, name string, args []string) error {
	if usesLima {
		return s.launchLimaTerminal(sb, name, args)
	}
	if runtime.GOOS == "windows" {
		mode, err := s.terminalHost(sb.ID)
		if err != nil {
			return err
		}
		title := "Lee Sandbox · " + strings.ReplaceAll(terminalPromptName(sb), ";", "；")
		if label != "" {
			title += " · " + label
		}
		return launchVisibleTerminal(s.Paths, sb.ID, mode, title, name, args)
	}
	for _, term := range [][]string{
		{"x-terminal-emulator", "-e"},
		{"gnome-terminal", "--"},
		{"konsole", "-e"},
		{"xterm", "-e"},
	} {
		bin, err := exec.LookPath(term[0])
		if err != nil {
			continue
		}
		a := append(append([]string{}, term[1:]...), name)
		a = append(a, args...)
		cmd := exec.Command(bin, a...)
		if err := cmd.Start(); err != nil {
			continue
		}
		go func() { _ = cmd.Wait() }()
		return nil
	}
	return errors.New("sbx: 没有找到可用的终端程序")
}
