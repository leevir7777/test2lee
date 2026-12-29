package sbx

import (
	"context"
	"errors"
	"fmt"
	"golang.org/x/crypto/ssh"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// This non-interactive check precedes the caller's separate visible SSH
// login. It needs stdout but must never allocate a temporary terminal.
func loginProbeCommand(ctx context.Context, exe string, opts []string, alias string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, exe, append(opts, "-T", alias, "id -un")...)
	cmd.SysProcAttr = hideWindow()
	return cmd
}

// A running distribution can predate the per-account setup. It may have
// only password authentication and a wildcard listener. Never replace the
// host pin just because an endpoint answers on the expected local port.
func verifyTerminalPin(data []byte, expected, guest string) bool {
	fields := strings.Fields(strings.TrimSpace(string(data)))
	key, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(guest))
	if err != nil || len(rest) > 0 || key.Type() != ssh.KeyAlgoED25519 || len(fields) < 3 ||
		fields[0] != expected || strings.ContainsAny(strings.TrimSpace(string(data)), "\r\n") {
		return false
	}
	return strings.Join(fields[1:3], " ") == strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
}

func terminalAuthArgs(a SSHAccessConfig) []string {
	return []string{"-F", a.Config, "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "PreferredAuthentications=publickey", "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=8"}
}

func (s *Service) terminalProfile(ctx context.Context, sb *Sandbox, a SSHAccessConfig) error {
	r := s.runtime
	if _, err := r.registeredPlacement(sb); err != nil {
		return err
	}
	dir := filepath.Dir(a.Config)
	if _, err := inspectWSLDirectory(dir); err != nil {
		return err
	}
	pin, err := os.ReadFile(filepath.Join(dir, "known_hosts"))
	if err != nil {
		return errors.New("缺少沙箱原有主机密钥记录，请先检查 SSH 设置")
	}
	host, err := r.HostKey(sb)
	if err != nil || !verifyTerminalPin(pin, hostKeyAlias(sb.SSHAlias(), sb.IdentityEpoch, a.Port), host) {
		return errors.New("沙箱 SSH 主机密钥与记录不符，已停止连接，请先核实沙箱身份")
	}
	st, _, err := s.readSSHSync(sb.ID)
	if err != nil || st.Pending || st.Writing != nil {
		return errors.New("SSH 公钥同步尚未完成，请先完成同步")
	}
	// A legacy setup is identified by its original managed socket, absence
	// of managed login files and absence of the local per-account key.
	key := accountFile(s.Paths, sb, a.User)
	fi, keyErr := os.Lstat(key)
	if errors.Is(keyErr, os.ErrNotExist) && a.User == "workspace" {
		if _, err := os.Lstat(key + ".pub"); !errors.Is(err, os.ErrNotExist) {
			return errors.New("SSH 专用私钥缺失，请先核实登录设置")
		}
		script := fmt.Sprintf(`set -eu
for file in /etc/ssh/lee-keys /etc/ssh/sshd_config.d/00-lee.conf /etc/profile.d/lee-sandbox.sh /etc/systemd/system/ssh.socket.d/31-lee-login.conf /etc/systemd/system/ssh.service.d/31-lee-login.conf; do
 test ! -e "$file" && test ! -L "$file" || exit 1
done
file=/etc/systemd/system/ssh.socket.d/sandbox.conf
test -f "$file"
test ! -L "$file"
test "$(stat -c '%%u' "$file")" = 0
test "$(cat "$file")" = "$(printf '[Socket]\nListenStream=\nListenStream=0.0.0.0:%d\nListenStream=[::]:%d\n' )"
test "$(systemctl show -p KillMode --value ssh.service)" = process
test -z "$(ss -H -nt state established 'sport = :%d')"
`, a.Port, a.Port, a.Port)
		if _, e := r.RootExecContext(ctx, sb, script); e != nil {
			return errors.New("无法安全升级此沙箱的旧 SSH 配置，请关闭现有 SSH 连接后重试，或在 SSH 登录页核实设置")
		}
		if err := r.setupLogin(sb, a.Port); err != nil {
			return err
		}
	} else if keyErr != nil || !fi.Mode().IsRegular() {
		return errors.New("未找到可用的沙箱专用密钥，请在 SSH 登录页核实账号设置")
	}
	// Regenerate the managed config only after the original host pin and
	// registration have been checked. Never consult the user's global config.
	if _, err := r.registeredPlacement(sb); err != nil {
		return err
	}
	if err := r.ensureTerminalPrompt(ctx, sb); err != nil {
		return err
	}
	_, err = s.Paths.WriteSSHAccess(sb, a.Port, host, s.sshIdentityFiles(sb)...)
	return err
}

func (s *Service) prepareTerminalLogin(id, user string) (SSHAccessConfig, error) {
	var zero SSHAccessConfig
	if user != "workspace" && user != "root" {
		return zero, ErrInvalid
	}
	exe, err := terminalSSHBinary()
	if err != nil {
		return zero, errors.New("请先安装系统 OpenSSH 客户端")
	}
	loginMu.Lock()
	defer loginMu.Unlock()
	first, err := s.get(id)
	if err != nil {
		return zero, err
	}
	unlock, err := s.acquireSandboxOpLock(first.ID, "ssh-login", "")
	if err != nil {
		return zero, err
	}
	defer unlock()
	sb, err := s.Store.GetSandbox(first.ID)
	if err != nil {
		return zero, err
	}
	if sb.webOnly() {
		return zero, errFullSandboxRequired
	}
	if sb.Status != StatusRunning || s.runtime == nil || !s.runtime.Running(sb) {
		return zero, errors.New("请先启动沙箱")
	}
	a, err := s.LoginAccess(sb.ID, user)
	if err != nil {
		return zero, err
	}
	if !loginIdentifier.MatchString(a.Alias) || a.Port < 1 || a.Port > 65535 {
		return zero, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	if err = s.terminalProfile(ctx, sb, a); err != nil {
		return zero, err
	}
	opts := terminalAuthArgs(a)
	cmd := loginProbeCommand(ctx, exe, opts, a.Alias)
	out, e := cmd.Output()
	if e != nil || strings.TrimSpace(string(out)) != user {
		return zero, fmt.Errorf("%s 公钥登录未通过，未打开终端。请检查 SSH 登录页的专用密钥和服务状态", user)
	}
	// Keep PAM authentication while requesting a quiet interactive login shell.
	args := append(opts, "-tt", a.Alias, `exec "$SHELL" -il`)
	if err := s.launchTerminal(sb, "SSH "+a.User, exe, args); err != nil {
		return zero, err
	}
	return a, nil
}
