package sbx

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/wsl2"
	"go.yaml.in/yaml/v3"
)

// The two host backends share the same Sandbox row and policy. Lima has
// separate kernels per VM, so a peer's proxy port is never a guest grant.
const usesLima = runtime.GOOS == "darwin"
const limaGateway = "192.168.5.2" // vendored Lima usernet maps just this address to host loopback.

func limaInstalled() WSLInfo {
	_, e := wsl2.LimaExecutable()
	if e != nil {
		return WSLInfo{Message: e.Error()}
	}
	if isElevated() {
		return WSLInfo{Message: "请使用普通 macOS 用户启动工作台"}
	}
	if !vzSupported() {
		return WSLInfo{Installed: true, Version: "Lima · VZ", Message: "当前 Mac 环境不提供 Apple 虚拟化，无法启动 Linux 虚拟机。"}
	}
	return WSLInfo{Version: "Lima · VZ", Installed: true, Usable: true, Message: "内置 Lima · Apple Virtualization"}
}

type limaGuestState struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Dir    string `json:"dir"`
	VMType string `json:"vmType"`
}

func limaInventory(data []byte, home string) (map[string]bool, error) {
	d := json.NewDecoder(bytes.NewReader(data))
	live := map[string]bool{}
	for {
		var v limaGuestState
		err := d.Decode(&v)
		if err == io.EOF {
			return live, nil
		}
		if err != nil {
			return nil, err
		}
		if !wsl2.LimaInstanceName(v.Name) {
			continue
		}
		if _, exists := live[v.Name]; exists || v.Dir != filepath.Join(home, v.Name) || v.VMType != "vz" {
			return nil, errors.New("虚拟机路径、驱动或名称与记录不符")
		}
		switch v.Status {
		case "Running":
			live[v.Name] = true
		case "Stopped", "Uninitialized":
			live[v.Name] = false
		default:
			return nil, errors.New("虚拟机状态无法确认")
		}
	}
}
func limaList(parent context.Context) (map[string]bool, error) {
	ctx, cancel := context.WithTimeout(parent, 8*time.Second)
	defer cancel()
	cmd, err := wsl2.LimaCommand(ctx, "list", "--json")
	if err != nil {
		return nil, err
	}
	out, err := cmd.Output()
	if err != nil {
		return nil, errors.New("无法读取 Lima 虚拟机状态")
	}
	return limaInventory(out, cmd.Dir)
}

func limaRun(parent context.Context, stdin string, args ...string) error {
	ctx, cancel := context.WithTimeout(parent, 20*time.Minute)
	defer cancel()
	cmd, err := wsl2.LimaCommand(ctx, args...)
	if err != nil {
		return err
	}
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	cmd.WaitDelay = 3 * time.Second
	var diagnostic bytes.Buffer
	cmd.Stderr = &diagnostic
	if err := cmd.Run(); err != nil {
		if ctx.Err() == context.Canceled {
			return ctx.Err()
		}
		if ctx.Err() == context.DeadlineExceeded {
			err = ctx.Err()
		}
		m := strings.TrimSpace(redactCredentials(diagnostic.String()))
		if len(m) > 600 {
			m = m[len(m)-600:]
		}
		return fmt.Errorf("Lima %s: %w %s", args[0], err, m)
	}
	return nil
}

// Digests and immutable URLs from the project's vendored Ubuntu image list.
// No fallback to an unsigned floating image or a Windows rootfs.
func limaTemplate(arch string, ssh int, mounts string) (string, error) {
	if ssh < 1024 || ssh > 65535 || !strings.HasPrefix(mounts, "mounts: ") || strings.ContainsAny(strings.TrimSuffix(mounts, "\n"), "\n\r") {
		return "", ErrInvalid
	}
	var machine, hash string
	switch arch {
	case "amd64":
		machine = "x86_64"
		hash = "ce8aacfc51dca2628edf87901336f21d0443bb9961d8523e727f33d76c2c77e2"
	case "arm64":
		machine = "aarch64"
		hash = "ea34206e23c020547e9545654f3ac9369bfd6e02b5d29e0686b143a14cbe73a7"
	default:
		return "", ErrInvalid
	}
	// The management account has passwordless sudo, so reserve a separate
	// UID. VirtioFS reports the host file owner's UID to the guest. Only the
	// unprivileged workspace user should inherit ownership of shared files.
	managementUID := 60000
	if os.Getuid() == managementUID {
		managementUID--
	}
	return fmt.Sprintf(`vmType: vz
arch: %s
cpus: 2
memory: "4GiB"
disk: "40GiB"
images:
- location: "https://cloud-images.ubuntu.com/releases/noble/release-20261213/ubuntu-24.04-server-cloudimg-%s.img"
  arch: %s
  digest: "sha256:%s"
user:
  name: leeops
  home: /home/leeops
  uid: %d
mountType: virtiofs
%s
ssh:
  loadDotSSHPubKeys: false
  forwardAgent: false
containerd:
  system: false
  user: false
propagateProxyEnv: false
provision:
- mode: boot
  script: |
    %s
portForwards:
- guestIP: "127.0.0.1"
  guestPort: %d
  hostIP: "127.0.0.1"
  hostPort: %d
  proto: tcp
- guestIP: "0.0.0.0"
  guestIPMustBeZero: false
  proto: any
  ignore: true
`, machine, arch, machine, hash, managementUID, strings.TrimSpace(mounts), strings.ReplaceAll(strings.TrimSpace(limaEarlyTracking), "\n", "\n    "), ssh, ssh), nil
}

type limaLease struct {
	ID            string `json:"id"`
	Created       string `json:"created"`
	DirectoryID   string `json:"directory_id"`
	Configuration string `json:"configuration"`
}

func limaDir(sb *Sandbox) (string, error) {
	if sb == nil || !wsl2.LimaInstanceName(sb.DistroName()) || sb.ID != "sbx_"+strings.TrimPrefix(sb.DistroName(), "lee-sandbox-sbx-") || sb.CreatedAt == "" {
		return "", ErrInvalid
	}
	home, err := wsl2.LimaHome()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, sb.DistroName()), nil
}
func limaLeaseFor(dir string, sb *Sandbox) (limaLease, []byte, error) {
	var l limaLease
	id, err := wslDirIdentity(dir)
	if err != nil {
		return l, nil, err
	}
	p := filepath.Join(dir, "lima.yaml")
	fi, e := os.Lstat(p)
	if e != nil || !fi.Mode().IsRegular() || fi.Size() > 2<<20 {
		return l, nil, errors.New("虚拟机配置文件无效")
	}
	data, e := os.ReadFile(p)
	if e != nil {
		return l, nil, e
	}
	l = limaLease{sb.ID, sb.CreatedAt, id, fmt.Sprintf("%x", sha256.Sum256(data))}
	return l, data, nil
}
func (r *Runtime) limaLeasePath(sb *Sandbox) string {
	return filepath.Join(r.Paths.RuntimeDir(sb.ID), "lima-owner.json")
}
func (r *Runtime) limaPlacement(sb *Sandbox) (wslPlacement, error) {
	dir, err := limaDir(sb)
	if err != nil {
		return wslPlacement{}, err
	}
	actual, _, err := limaLeaseFor(dir, sb)
	if err != nil {
		return wslPlacement{}, err
	}
	b, e := os.ReadFile(r.limaLeasePath(sb))
	var expected limaLease
	if e != nil || json.Unmarshal(b, &expected) != nil || expected != actual {
		return wslPlacement{}, errors.New("无法验证当前沙箱的虚拟机身份或配置，未执行操作")
	}
	return wslPlacement{Root: dir, DirectoryID: actual.DirectoryID, RegistrationID: actual.Configuration}, nil
}
func (r *Runtime) limaState(sb *Sandbox) (RuntimeState, error) {
	dir, err := limaDir(sb)
	if err != nil {
		return RuntimeUnknown, err
	}
	if _, err := os.Lstat(dir); os.IsNotExist(err) {
		return RuntimeAbsent, nil
	}
	if _, err = r.limaPlacement(sb); err != nil {
		return RuntimeUnknown, err
	}
	return RuntimeInstalled, nil
}

func (r *Runtime) createLima(ctx context.Context, sb *Sandbox, p Ports, log io.Writer) error {
	if !vzSupported() {
		return errors.New("当前 Mac 环境不提供 Apple 虚拟化，无法启动 Linux 虚拟机。")
	}
	dir, err := limaDir(sb)
	if err != nil {
		return err
	}
	if _, err = os.Lstat(dir); !os.IsNotExist(err) {
		return errors.New("虚拟机目录已存在或不可访问")
	}
	mounts, err := limaMounts(r.limaService, sb)
	if err != nil {
		return err
	}
	config, err := limaTemplate(runtime.GOARCH, p.SSH, mounts)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(r.Paths.RuntimeDir(sb.ID), 0700); err != nil {
		return err
	}
	if log != nil {
		fmt.Fprintln(log, "正在准备 Ubuntu 24.04 虚拟机…")
	}
	if err = limaRun(ctx, config, "create", "--tty=false", "--name="+sb.DistroName(), "-"); err != nil {
		return err
	}
	l, _, err := limaLeaseFor(dir, sb)
	if err != nil {
		return err
	}
	return writeJSONAtomic(r.limaLeasePath(sb), l)
}

func changeLimaMounts(original []byte, mounts string) ([]byte, error) {
	return changeLimaConfig(original, mounts, 0)
}

func changeLimaConfig(original []byte, mounts string, ssh int) ([]byte, error) {
	var doc map[string]any
	if err := yaml.Unmarshal(original, &doc); err != nil {
		return nil, err
	}
	var wanted map[string]any
	if err := yaml.Unmarshal([]byte(mounts), &wanted); err != nil {
		return nil, err
	}
	items, ok := wanted["mounts"].([]any)
	if !ok || len(wanted) != 1 || doc["vmType"] != "vz" {
		return nil, ErrInvalid
	}
	doc["mounts"] = items
	if ssh != 0 {
		if ssh < 1024 || ssh > 65535 {
			return nil, ErrInvalid
		}
		if _, ok := doc["provision"]; !ok {
			doc["provision"] = []any{map[string]any{"mode": "boot", "script": limaEarlyTracking}}
		}
		// Refresh the *entire* port policy on upgrades. Lima defaults
		// guestIPMustBeZero to true for 0.0.0.0, so a bare "ignore"
		// there misses listeners bound to individual guest interfaces.
		doc["portForwards"] = []any{
			map[string]any{"guestIP": "127.0.0.1", "hostIP": "127.0.0.1", "guestPort": ssh, "hostPort": ssh, "proto": "tcp"},
			map[string]any{"guestIP": "0.0.0.0", "guestIPMustBeZero": false, "ignore": true, "proto": "any"},
		}
	}
	return yaml.Marshal(doc)
}
func (r *Runtime) refreshLimaMounts(sb *Sandbox, live bool) error {
	p, err := r.limaPlacement(sb)
	if err != nil {
		return err
	}
	mounts, err := limaMounts(r.limaService, sb)
	if err != nil {
		return err
	}
	old, b, err := limaLeaseFor(p.Root, sb)
	if err != nil || old.DirectoryID != p.DirectoryID || old.Configuration != p.RegistrationID {
		return ErrInvalid
	}
	ports, err := r.Paths.LookupPorts(sb.ID)
	if err != nil {
		return err
	}
	next, err := changeLimaConfig(b, mounts, ports.SSH)
	if err != nil {
		return err
	}
	var existing map[string]any
	if err = yaml.Unmarshal(b, &existing); err != nil {
		return err
	}
	normalized, err := yaml.Marshal(existing)
	if err != nil {
		return err
	}
	if bytes.Equal(normalized, next) {
		return nil
	}
	if live {
		return errors.New("请先停止虚拟机再更新共享目录或端口规则")
	}
	target := filepath.Join(p.Root, "lima.yaml")
	if err = writeFileAtomic(target, next, 0600); err != nil {
		return err
	}
	old.Configuration = fmt.Sprintf("%x", sha256.Sum256(next))
	if err := writeJSONAtomic(r.limaLeasePath(sb), old); err != nil {
		return errors.Join(err, writeFileAtomic(target, b, 0600))
	}
	return nil
}
