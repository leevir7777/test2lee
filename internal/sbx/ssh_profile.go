package sbx

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"golang.org/x/crypto/ssh"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"unicode"
)

var loginMu sync.Mutex
var loginIdentifier = regexp.MustCompile("^[a-zA-Z0-9_-]{1,90}$")
var shortAlias = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_-]{0,30}$")

func accessOf(sb *Sandbox) SSHAccess {
	var opt SSHAccess
	if sb.SSHAccessJSON == "" {
		return SSHAccess{Enabled: true, PasswordAuthentication: true}
	}
	if json.Unmarshal([]byte(sb.SSHAccessJSON), &opt) != nil {
		return SSHAccess{}
	}
	return opt
}
func loginAlias(sb *Sandbox, user string) string {
	a := sb.SSHAlias()
	if shortAlias.MatchString(accessOf(sb).ShortName) {
		a = "lee-" + accessOf(sb).ShortName
	}
	if user == "root" {
		a += "-root"
	}
	return a
}
func accountFile(p Paths, sb *Sandbox, user string) string {
	return filepath.Join(p.SSHAccessDir(), sb.ID, "id_"+user)
}

// Only public data enters WSL. A corrupt key is never silently replaced.
func ensureAccountKey(file string) (string, error) {
	if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
		return "", err
	}
	if fi, err := os.Lstat(file); err == nil && !fi.Mode().IsRegular() {
		return "", ErrInvalid
	}
	data, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		_, key, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			return "", e
		}
		pk, e := ssh.MarshalPrivateKey(key, "Lee Sandbox")
		if e != nil {
			return "", e
		}
		data = pem.EncodeToMemory(pk)
		f, e := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			return "", e
		}
		if e = protectLoginFile(f); e == nil {
			_, e = f.Write(data)
		}
		ce := f.Close()
		if e == nil {
			e = ce
		}
		if e != nil {
			_ = os.Remove(file)
			return "", e
		}
	} else if err != nil {
		return "", err
	}
	signer, err := ssh.ParsePrivateKey(data)
	if err != nil {
		return "", fmt.Errorf("SSH 密钥不可读，请检查本机权限和文件")
	}
	pub := ssh.MarshalAuthorizedKey(signer.PublicKey())
	if err = writeLoginFile(file+".pub", pub, 0644); err != nil {
		return "", err
	}
	return strings.TrimSpace(string(pub)), nil
}

func (r *Runtime) setupLogin(sb *Sandbox, port int) error {
	return r.setupLoginContext(context.Background(), sb, port)
}

func (r *Runtime) setupLoginContext(ctx context.Context, sb *Sandbox, port int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !loginIdentifier.MatchString(sb.ID) || port <= 0 || port > 65535 {
		return ErrInvalid
	}
	opt := accessOf(sb)
	if !opt.Enabled {
		return errors.New("此沙箱已关闭 SSH 访问")
	}
	workspace, err := ensureAccountKey(accountFile(r.Paths, sb, "workspace"))
	if err != nil {
		return err
	}
	root := ""
	users := "workspace"
	if opt.RootLogin {
		root, err = ensureAccountKey(accountFile(r.Paths, sb, "root"))
		if err != nil {
			return err
		}
		users += " root"
	}
	// The managed key file is separate from the user's own authorized_keys.
	// ssh.socket is constrained to loopback even with password login enabled.
	script := renderSSHServerSetupScript(sb, port, opt.RootLogin, opt.PasswordAuthentication, workspace, root)
	if usesLima && r.limaService != nil {
		script = renderLimaLogin(sb, port, workspace, root)
		_, err := (limaBootstrap{r: r, sb: sb}).step(ctx, "配置 SSH 登录", script, 30)
		return err
	}
	if out, err := r.RootExec(sb, script); err != nil {
		return fmt.Errorf("应用本机 SSH 访问失败 %w %s", err, strings.TrimSpace(out))
	}
	return nil
}

// Keep the old marker for managed upgrades. The shell's locale follows the
// sandbox independently of the single Chinese prompt and produces no banner.
func sshWelcomeProfile(_ string) string {
	return `# Lee Sandbox managed profile: LEE_SSH_WELCOME
if [ -n "${SSH_CONNECTION:-}${LEE_LOCAL_TERMINAL:-}" ] && [ -t 1 ] && [ -n "${BASH_VERSION:-}${ZSH_VERSION:-}" ]; then
 [ ! -r /etc/profile.d/00-lee-sandbox-locale.sh ] || . /etc/profile.d/00-lee-sandbox-locale.sh
 case $- in
  *i*) [ ! -r /etc/profile.d/lee-sandbox-prompt ] || . /etc/profile.d/lee-sandbox-prompt ;;
 esac
fi
`
}

func installSSHWelcome(id string) string {
	return `test ! -L /etc/profile.d/lee-sandbox.sh
if test -e /etc/profile.d/lee-sandbox.sh; then
 test -f /etc/profile.d/lee-sandbox.sh
 grep -Fq 'LEE_SSH_WELCOME' /etc/profile.d/lee-sandbox.sh
fi
lee_welcome=$(mktemp /etc/profile.d/.lee-welcome.XXXXXX)
cat >"$lee_welcome" <<'LEE'
` + sshWelcomeProfile(id) + `LEE
chmod 0644 "$lee_welcome"
if cmp -s "$lee_welcome" /etc/profile.d/lee-sandbox.sh; then
 rm -f -- "$lee_welcome"
else
 mv -fT "$lee_welcome" /etc/profile.d/lee-sandbox.sh
fi
`
}

// Both shells perform an extra round of expansion when drawing a prompt.
// Keep the name as data even with promptvars or PROMPT_SUBST enabled.
func terminalPromptName(sb *Sandbox) string {
	name := strings.Map(func(r rune) rune {
		switch r {
		case '$', '%', '\\', 96, '\'', '"', '!', '[', ']':
			return r + 0xfee0 // full-width visual equivalents
		}
		if !unicode.IsPrint(r) {
			return ' '
		}
		return r
	}, sb.Name)
	if name = strings.TrimSpace(name); name == "" {
		return "未命名沙箱"
	}
	return name
}

// A separate file without a .sh suffix is sourced only by the interactive
// Bash/Zsh branch above. No shell-specific syntax reaches /bin/sh.
func terminalPromptScript(sb *Sandbox) string {
	return `# Lee Sandbox managed terminal prompt
__lee_prompt() {
 # Run once after user login scripts, not during system profile setup.
 if [ "${1:-}" != init ] && [ -n "${LEE_LOCAL_TERMINAL:-}" ] && [ "$EUID" != 0 ] && [ -z "${__lee_proxy_loaded:-}" ]; then
  __lee_proxy_loaded=1
  if [ "${LEE_PROXY_UNVERIFIED:-}" = 1 ]; then
   unset BASH_ENV LEE_PROXY_USERNAME LEE_PROXY_PASSWORD LEE_PROXY_HOST LEE_PROXY_PORT
   export HTTP_PROXY=http://127.0.0.1:0
   export HTTPS_PROXY=$HTTP_PROXY ALL_PROXY=$HTTP_PROXY http_proxy=$HTTP_PROXY https_proxy=$HTTP_PROXY all_proxy=$HTTP_PROXY
   export NO_PROXY=localhost,127.0.0.1,::1 no_proxy=localhost,127.0.0.1,::1
   printf '%s\n' '未能核实沙箱代理，本终端已暂停代理访问。请检查沙箱网络后重新打开终端。' >&2
  else
   case $- in *x*) set +x; . ` + guestProxyEnvFile + ` 2>/dev/null || :; set -x ;;
    *) [ ! -r ` + guestProxyEnvFile + ` ] || . ` + guestProxyEnvFile + ` ;;
   esac
  fi
 fi
 local lee_label=` + shQuote("容器中 · "+terminalPromptName(sb)) + `
 if [ "$EUID" = 0 ]; then lee_label="$lee_label · root"; fi
 local lee_arrow='➜'
 if [ "${LEE_LOCAL_TERMINAL:-}" = classic ]; then lee_arrow='>'; fi
 if [ -n "${ZSH_VERSION:-}" ]; then
  PROMPT='%B%F{yellow}['"$lee_label"']%f%b %F{green}'"$lee_arrow"'%f %F{blue}%~%f '
 else
  PS1='\[\033[1;33m\]['"$lee_label"']\[\033[0m\] \[\033[32m\]'"$lee_arrow"'\[\033[0m\] \[\033[34m\]\w\[\033[0m\] '
 fi
}
if [ -n "${ZSH_VERSION:-}" ]; then
 autoload -Uz add-zsh-hook
 add-zsh-hook precmd __lee_prompt
elif [ -n "${BASH_VERSION:-}" ]; then
 if (( BASH_VERSINFO[0] > 5 || (BASH_VERSINFO[0] == 5 && BASH_VERSINFO[1] >= 1) )); then
  case " ${PROMPT_COMMAND[*]-} " in
    *' __lee_prompt '*) ;;
    *) PROMPT_COMMAND+=(__lee_prompt) ;;
  esac
 else
  case "${PROMPT_COMMAND-}" in
   *__lee_prompt*) ;;
   *) PROMPT_COMMAND="${PROMPT_COMMAND-}
__lee_prompt" ;;
  esac
 fi
fi
__lee_prompt init
`
}

func installTerminalPrompt(sb *Sandbox) string {
	return `lee_prompt=/etc/profile.d/lee-sandbox-prompt
test ! -L "$lee_prompt"
if test -e "$lee_prompt"; then
 test -f "$lee_prompt"
 grep -Fxq '# Lee Sandbox managed terminal prompt' "$lee_prompt"
fi
lee_tmp=$(mktemp /etc/profile.d/.lee-prompt.XXXXXX)
cat >"$lee_tmp" <<'LEE_PROMPT'
` + terminalPromptScript(sb) + `LEE_PROMPT
chmod 0644 "$lee_tmp"
if cmp -s "$lee_tmp" "$lee_prompt"; then
 rm -f -- "$lee_tmp"
else
 mv -fT "$lee_tmp" "$lee_prompt"
fi
` + installSSHWelcome(sb.ID) + `
if test -f /etc/zsh/zprofile && ! grep -Fq '/etc/profile.d/lee-sandbox.sh' /etc/zsh/zprofile; then
 test ! -L /etc/zsh/zprofile
 printf '\n[ ! -r /etc/profile.d/lee-sandbox.sh ] || . /etc/profile.d/lee-sandbox.sh\n' >> /etc/zsh/zprofile
fi
`
}

func (r *Runtime) ensureTerminalPrompt(ctx context.Context, sb *Sandbox) error {
	if r == nil || sb == nil || !loginIdentifier.MatchString(sb.ID) {
		return ErrInvalid
	}
	_, err := r.RootExecContext(ctx, sb, "set -euo pipefail\n"+installTerminalPrompt(sb))
	if err != nil {
		return fmt.Errorf("更新沙箱终端提示失败：%w", err)
	}
	return nil
}

// A managed distribution must not re-open the previous boot's SSH listener
// while an offline revocation is pending. /run is cleared on a fresh boot.
// Keep the marker outside the workspace's control. Gate service activation
// as well as the socket, including a previously enabled ssh.service.
const installSSHGate = `for unit in ssh.socket ssh.service; do
 dir=/etc/systemd/system/$unit.d
 install -d -m 0755 "$dir"
 gate=$dir/31-lee-login.conf
 test ! -L "$gate"
 if test -e "$gate"; then grep -Fqx '# Lee Sandbox login gate' "$gate"; fi
 tmp=$(mktemp "$dir/.lee-login.XXXXXXXX")
 printf '%s\n' '# Lee Sandbox login gate' '[Unit]' 'ConditionPathExists=/run/lee-sandbox-ssh-ready' >"$tmp"
 chmod 0644 "$tmp"
 mv -fT -- "$tmp" "$gate"
done
`

// renderSSHServerSetupScript renders the deterministic guest sshd setup.
// The managed 00-lee.conf is rewritten atomically by the guest script, so
// repeated setup does not accumulate duplicate directives.
func renderSSHServerSetupScript(sb *Sandbox, port int, rootLogin, passwordAuth bool, keyParts ...string) string {
	workspaceKey, rootKey := "", ""
	if len(keyParts) > 0 {
		workspaceKey = keyParts[0]
	}
	if len(keyParts) > 1 {
		rootKey = keyParts[1]
	}
	users := "workspace"
	if rootLogin {
		users += " root"
	}
	return fmt.Sprintf(`set -euo pipefail
umask 022
install -d -m 0755 /etc/ssh/lee-keys /etc/ssh/sshd_config.d /etc/systemd/system/ssh.socket.d /run/sshd
ssh-keygen -A >/dev/null
printf '%%s\n' '%s' > /etc/ssh/lee-keys/workspace
printf '%%s\n' '%s' > /etc/ssh/lee-keys/root
cat >/etc/ssh/sshd_config.d/00-lee.conf <<'LEE'
ListenAddress 127.0.0.1
Port %d
PermitRootLogin %s
AllowUsers %s
PubkeyAuthentication yes
PasswordAuthentication %s
PermitEmptyPasswords no
KbdInteractiveAuthentication no
UsePAM yes
PrintMotd no
PrintLastLog no
AcceptEnv LANG LC_*
AuthorizedKeysFile /etc/ssh/lee-keys/%%u .ssh/authorized_keys
LEE
cat >/etc/systemd/system/ssh.socket.d/sandbox.conf <<'LEE'
[Socket]
ListenStream=
ListenStream=127.0.0.1:%d
LEE
%s
/usr/sbin/sshd -t
%s
systemctl daemon-reload
systemctl stop ssh.service || true
test ! -L /run/lee-sandbox-ssh-ready
install -m 0600 -o root -g root /dev/null /run/lee-sandbox-ssh-ready
trap 'rm -f -- /run/lee-sandbox-ssh-ready' ERR
systemctl restart ssh.socket
systemctl is-active --quiet ssh.socket
trap - ERR
`, workspaceKey, rootKey, port, yesNo(rootLogin), users, yesNo(passwordAuth), port, installTerminalPrompt(sb), installSSHGate)
}

// renderSSHServerSetupScriptForTest is the test-facing wrapper that does not
// require generated host keys.
func renderSSHServerSetupScriptForTest(sb *Sandbox, port int, rootLogin, passwordAuth bool) string {
	return renderSSHServerSetupScript(sb, port, rootLogin, passwordAuth, "", "")
}

func (s *Service) updateLogin(sb *Sandbox, opt SSHAccess) error {
	loginMu.Lock()
	defer loginMu.Unlock()
	if !opt.Enabled || (opt.ShortName != "" && (!shortAlias.MatchString(opt.ShortName) || strings.HasSuffix(strings.ToLower(opt.ShortName), "-root") || strings.HasPrefix(strings.ToLower(opt.ShortName), "sandbox-"))) {
		return fmt.Errorf("%w: 别名限 1–31 个英文字母、数字、下划线或短横线，不能以 -root 结尾", ErrInvalid)
	}
	next := *sb
	next.SSHAccessJSON = jsonText(opt)
	all, err := s.Store.ListSandboxes()
	if err != nil {
		return err
	}
	for _, v := range all {
		if v.ID != sb.ID && strings.EqualFold(loginAlias(v, "workspace"), loginAlias(&next, "workspace")) {
			return fmt.Errorf("%w: 别名已被其他沙箱使用", ErrInvalid)
		}
	}
	ports, err := s.Paths.LookupPorts(sb.ID)
	if err != nil {
		return err
	}
	if sb.Status != StatusRunning || !s.runtime.Running(sb) {
		return fmt.Errorf("%w: 请先启动沙箱", ErrInvalid)
	}
	unlock, err := s.acquireSandboxOpLock(sb.ID, "ssh-login", "")
	if err != nil {
		return err
	}
	defer unlock()
	if st, _, err := s.readSSHSync(sb.ID); err != nil {
		return err
	} else if st.Pending {
		return errors.New("SSH 同步尚未完成，请先处理密钥同步请求再更改登录策略")
	}
	if err = s.Store.beginStateWrite(); err != nil {
		return err
	}
	defer s.Store.endStateWrite()
	revert := func(cause error) error {
		return errors.Join(cause, s.runtime.setupLogin(sb, ports.SSH), s.refreshSSHAccess(sb))
	}
	if err = s.runtime.setupLogin(&next, ports.SSH); err != nil {
		return revert(err)
	}
	if err = s.refreshSSHAccess(&next); err != nil {
		return revert(err)
	}
	result, err := s.Store.db.Exec("UPDATE sandboxes SET ssh_access_json=? WHERE id=? AND ssh_access_json=?", next.SSHAccessJSON, sb.ID, sb.SSHAccessJSON)
	if err != nil {
		return revert(err)
	}
	if n, e := result.RowsAffected(); e != nil || n != 1 {
		return revert(errors.New("配置已变更，请刷新"))
	}
	sb.SSHAccessJSON = next.SSHAccessJSON
	return nil
}

func (s *Service) LoginAccess(id, user string) (SSHAccessConfig, error) {
	sb, err := s.get(id)
	if err != nil {
		return SSHAccessConfig{}, err
	}
	if sb.webOnly() {
		return SSHAccessConfig{}, errFullSandboxRequired
	}
	opt := accessOf(sb)
	if user == "" {
		user = "workspace"
	}
	if !opt.Enabled || (user != "workspace" && !(user == "root" && opt.RootLogin)) {
		return SSHAccessConfig{}, fmt.Errorf("%w: 该账号尚未开启 SSH", ErrInvalid)
	}
	a, err := s.Paths.SSHAccess(sb)
	if err != nil {
		return a, err
	}
	a.User = user
	a.Alias = loginAlias(sb, user)
	a.Command = fmt.Sprintf("ssh -F %q %s", filepath.ToSlash(a.Config), a.Alias)
	return a, nil
}

// Install one reversible, explicit user-level Include. Preserve unrelated bytes.
func (p Paths) includeLine() string {
	return "Include \"" + filepath.ToSlash(filepath.Join(p.SSHAccessDir(), "aliases.config")) + "\""
}
func (p Paths) aliasLinked() bool {
	b, e := os.ReadFile(filepath.Join(hostSSHDir(), "config"))
	return e == nil && strings.Contains("\n"+strings.ReplaceAll(string(b), "\r\n", "\n")+"\n", "\n"+p.includeLine()+"\n")
}
func (p Paths) linkAliases(on bool) error {
	loginMu.Lock()
	defer loginMu.Unlock()
	home := hostSSHDir()
	if home == "" || !filepath.IsAbs(home) || strings.ContainsAny(p.includeLine(), "\r\n*?[]%") || strings.Count(p.includeLine(), "\"") != 2 {
		return ErrInvalid
	}
	if err := os.MkdirAll(home, 0700); err != nil {
		return err
	}
	path := filepath.Join(home, "config")
	if fi, e := os.Lstat(path); e == nil && !fi.Mode().IsRegular() {
		return ErrInvalid
	}
	b, e := os.ReadFile(path)
	if e != nil && !errors.Is(e, os.ErrNotExist) {
		return e
	}
	if strings.ContainsRune(string(b), 0) {
		return errors.New("请先将 SSH config 保存为 UTF-8")
	}
	original := string(b)
	line := p.includeLine() + "\n"
	if on == p.aliasLinked() {
		return nil
	}
	if on {
		if err := p.refreshAliasesConfig(); err != nil {
			return err
		}
		if len(b) > 0 {
			if err := writeLoginFile(path+".lee-backup-"+randomHex(4), b, 0600); err != nil {
				return err
			}
		}
		original = line + original
	} else {
		if !strings.HasPrefix(original, line) {
			return errors.New("SSH 配置已经手动修改，未移除 Include")
		}
		original = strings.TrimPrefix(original, line)
	}
	return writeLoginFile(path, []byte(original), 0600)
}

func writeLoginFile(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".lee-access-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(mode); err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); e != nil && err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
