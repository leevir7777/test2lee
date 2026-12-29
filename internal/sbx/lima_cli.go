package sbx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/wsl2"
)

func (s *Service) limaCLIInstaller(ctx context.Context, sb *Sandbox) (string, error) {
	if _, err := s.runtime.limaPlacement(sb); err != nil {
		return "", err
	}
	ports, err := s.Paths.LookupPorts(sb.ID)
	if err != nil {
		return "", err
	}
	if err = s.runtime.checkLimaNetwork(ctx, sb, ports); err != nil {
		return "", err
	}
	spec, err := s.guestProxySpecContext(ctx, sb, s.kernel(sb))
	if err != nil {
		return "", err
	}
	if spec.Host != limaGateway || spec.Port != ports.VMSocks || spec.Password == "" {
		return "", ErrLineRevisionConflict
	}
	if err = s.installGuestProxyEnv(ctx, sb, spec); err != nil {
		return "", err
	}
	return limaCLIInstallScript(spec.Port), nil
}

// Fetch the complete installer via the verified path before handing it to
// bash. Do not source user login files, inherit host proxies or pass proxy
// credentials on the command line. The installation runs as workspace.
func limaCLIInstallScript(port int) string {
	return fmt.Sprintf(`set -eu
runuser -u workspace -- env -i HOME=/workspace PATH=/workspace/.local/bin:/usr/local/bin:/usr/bin:/bin /bin/bash --noprofile --norc -s <<'LEE_INSTALL'
set -eo pipefail
cd "$HOME"
. %s
test "$LEE_PROXY_HOST" = "%s"
test "$LEE_PROXY_PORT" = "%d"
test -n "$HTTPS_PROXY" && test -n "$LEE_PROXY_PASSWORD" || exit 1
umask 077
tmp=$(mktemp)
trap 'rm -f -- "$tmp"' EXIT
curl -q --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 90 --retry 2 -fsSL https://claude.ai/install.sh -o "$tmp"
test -s "$tmp"
bash -n "$tmp"
timeout 480 bash "$tmp" </dev/null
test -x %s
LEE_INSTALL
`, guestProxyEnvFile, limaGateway, port, ClaudeBinary)
}

// Backups are transferred on the existing private management channel. Never
// grant a VM a share of the workbench data directory or another sandbox.
func (r *Runtime) limaCLIStream(ctx context.Context, sb *Sandbox, script string) (*exec.Cmd, error) {
	if _, err := r.limaPlacement(sb); err != nil {
		return nil, err
	}
	return wsl2.LimaGuestCommand(ctx, false, "-d", sb.DistroName(), "-u", "workspace", "--exec", "/bin/bash", "--noprofile", "--norc", "-c", script)
}

func (r *Runtime) limaSaveCLI(sb *Sandbox, hostPath, version string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd, err := r.limaCLIStream(ctx, sb, `set -eu
test -f /workspace/.local/bin/claude
exec cat -- /workspace/.local/bin/claude`)
	if err != nil {
		return "", err
	}
	dir := filepath.Dir(hostPath)
	f, err := os.CreateTemp(dir, ".lee-cli-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	cmd.Stdout = f
	if err = cmd.Run(); err != nil {
		return "", errors.New("未能从虚拟机备份 Claude Code")
	}
	if !limaELF(f) || f.Close() != nil {
		return "", errors.New("虚拟机 CLI 备份无效")
	}
	if err = os.Link(f.Name(), hostPath); err != nil {
		return "", err
	}
	if err = writeFileAtomic(hostPath+".version", []byte(version), 0600); err != nil {
		return "", err
	}
	return hostPath, nil
}

func limaELF(f *os.File) bool {
	var h [4]byte
	_, err := f.ReadAt(h[:], 0)
	return err == nil && string(h[:]) == "\x7fELF"
}

func (r *Runtime) limaRestoreCLI(sb *Sandbox, hostPath string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	f, err := os.Open(hostPath)
	if err != nil {
		return err
	}
	defer f.Close()
	if !limaELF(f) {
		return errors.New("无效的 Linux CLI 备份")
	}
	info, err := f.Stat()
	if err != nil {
		return err
	}
	cmd, err := r.limaCLIStream(ctx, sb, fmt.Sprintf(`set -eu
umask 077
mkdir -p /workspace/.local/bin
tmp=$(mktemp /workspace/.local/bin/.lee-restore-XXXXXXXX)
trap 'rm -f -- "$tmp"' EXIT
cat > "$tmp"
test "$(stat -c %%s "$tmp")" = "%d"
chmod 0755 "$tmp"
mv -fT -- "$tmp" /workspace/.local/bin/claude`, info.Size()))
	if err != nil {
		return err
	}
	cmd.Stdin = io.LimitReader(f, info.Size())
	if err := cmd.Run(); err != nil {
		return errors.New("虚拟机 CLI 恢复失败")
	}
	return nil
}
