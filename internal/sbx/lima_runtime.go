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

	"github.com/docker/go-units"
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

// A broken VM is still registered. It must not count as stopped, and it
// must not take unrelated VMs offline in the sidebar. Whole-workbench
// operations require a complete, valid inventory.
type limaObservation struct {
	running bool
	err     error
}

type limaObservations map[string]limaObservation

func parseLimaObservations(data []byte, home string) (limaObservations, error) {
	d := json.NewDecoder(bytes.NewReader(data))
	live := limaObservations{}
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
			live[v.Name] = limaObservation{err: errors.New("虚拟机路径、驱动或名称与记录不符")}
			continue
		}
		switch v.Status {
		case "Running":
			live[v.Name] = limaObservation{running: true}
		case "Stopped", "Uninitialized":
			live[v.Name] = limaObservation{}
		default:
			live[v.Name] = limaObservation{err: errors.New("虚拟机状态无法确认")}
		}
	}
}

func (states limaObservations) checked(target string) (map[string]bool, error) {
	live := make(map[string]bool, len(states))
	for name, state := range states {
		if target != "" && target != name {
			return nil, errors.New("虚拟机查询返回了其他实例")
		}
		if state.err != nil {
			return nil, state.err
		}
		live[name] = state.running
	}
	if target != "" && len(live) != 1 {
		return nil, errors.New("未找到指定虚拟机")
	}
	return live, nil
}

func queryLima(parent context.Context, target string) (limaObservations, error) {
	ctx, cancel := context.WithTimeout(parent, 8*time.Second)
	defer cancel()
	args := []string{"list", "--json"}
	if target != "" {
		if !wsl2.LimaInstanceName(target) {
			return nil, ErrInvalid
		}
		args = append(args, target)
	}
	cmd, err := wsl2.LimaCommand(ctx, args...)
	if err != nil {
		return nil, err
	}
	out, err := cmd.Output()
	if err != nil {
		return nil, errors.New("无法读取 Lima 虚拟机状态")
	}
	return parseLimaObservations(out, cmd.Dir)
}

func limaList(parent context.Context) (map[string]bool, error) {
	states, err := queryLima(parent, "")
	if err != nil {
		return nil, err
	}
	return states.checked("")
}

// limactl list --json NAME inspects just NAME. A missing name makes
// limactl exit nonzero, so use this only for an already owned VM.
func limaTarget(parent context.Context, sb *Sandbox) (map[string]bool, error) {
	if sb == nil || !wsl2.LimaInstanceName(sb.DistroName()) {
		return nil, ErrInvalid
	}
	name := sb.DistroName()
	states, err := queryLima(parent, name)
	if err != nil {
		return nil, err
	}
	return states.checked(name)
}

// A yet-to-be-created VM needs positive evidence of vacancy. --quiet
// lists names without opening unrelated, possibly damaged VM configs.
func verifyLimaVacant(parent context.Context, name string) error {
	if !wsl2.LimaInstanceName(name) {
		return ErrInvalid
	}
	ctx, cancel := context.WithTimeout(parent, 8*time.Second)
	defer cancel()
	cmd, err := wsl2.LimaCommand(ctx, "list", "--quiet")
	if err != nil {
		return err
	}
	out, err := cmd.Output()
	if err != nil {
		return errors.New("无法查询虚拟机名称")
	}
	for _, line := range strings.Fields(string(out)) {
		if strings.EqualFold(name, line) {
			return errors.New("已存在同名虚拟机，已保留原数据")
		}
	}
	if vacant, err := wsl2.LimaInstanceVacant(name); err != nil || !vacant {
		return errors.New("无法确认虚拟机名称可用，已保留原数据")
	}
	return ctx.Err()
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
	defaults, _, err := desiredLimaResources(&Sandbox{})
	if err != nil {
		return "", err
	}
	return limaTemplateFor(arch, ssh, mounts, defaults)
}

func limaTemplateFor(arch string, ssh int, mounts string, resources limaResources) (string, error) {
	if resources.CPUs <= 0 || resources.MemoryGiB <= 0 {
		return "", ErrInvalid
	}
	if ssh < 1024 || ssh > 65535 || !strings.HasPrefix(mounts, "mounts: ") || strings.ContainsAny(strings.TrimSuffix(mounts, "\n"), "\n\r") {
		return "", ErrInvalid
	}
	var machine, hash, managementTransport string
	switch arch {
	case "amd64":
		machine = "x86_64"
		hash = "ce8aacfc51dca2628edf87901336f21d0443bb9961d8523e727f33d76c2c77e2"
	case "arm64":
		machine = "aarch64"
		// VZ otherwise negotiates AF_VSOCK on guests that support it.
		// Only usernet SSH produces the TCP/22 replies observed by
		// activateAfterReply. The workspace login is a separate forward.
		managementTransport = "  overVsock: false\n"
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
cpus: %d
memory: "%dGiB"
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
%s  loadDotSSHPubKeys: false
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
`, machine, resources.CPUs, resources.MemoryGiB, arch, machine, hash, managementUID, strings.TrimSpace(mounts), managementTransport, strings.ReplaceAll(strings.TrimSpace(limaEarlyTracking), "\n", "\n    "), ssh, ssh), nil
}

type limaLease struct {
	ID            string `json:"id"`
	Created       string `json:"created"`
	DirectoryID   string `json:"directory_id"`
	Configuration string `json:"configuration"`
	// During one atomic YAML replacement only, either the old or new
	// digest is valid. Both belong to exactly this same guest generation.
	Pending string `json:"pending_configuration,omitempty"`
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
	l = limaLease{ID: sb.ID, Created: sb.CreatedAt, DirectoryID: id, Configuration: fmt.Sprintf("%x", sha256.Sum256(data))}
	return l, data, nil
}
func (r *Runtime) limaLeasePath(sb *Sandbox) string {
	return filepath.Join(r.Paths.RuntimeDir(sb.ID), "lima-owner.json")
}
func (r *Runtime) limaPlacement(sb *Sandbox) (wslPlacement, error) {
	p, _, _, err := r.ownedLimaConfig(sb)
	return p, err
}

func (r *Runtime) ownedLimaConfig(sb *Sandbox) (wslPlacement, []byte, bool, error) {
	dir, err := limaDir(sb)
	if err != nil {
		return wslPlacement{}, nil, false, err
	}
	actual, data, err := limaLeaseFor(dir, sb)
	if err != nil {
		return wslPlacement{}, nil, false, err
	}
	path := r.limaLeasePath(sb)
	fi, e := os.Lstat(path)
	if e != nil || !fi.Mode().IsRegular() || fi.Size() > 8192 {
		return wslPlacement{}, nil, false, errors.New("无法确认虚拟机归属文件")
	}
	b, e := os.ReadFile(path)
	var expected limaLease
	if e != nil || json.Unmarshal(b, &expected) != nil || !expected.matches(actual) {
		return wslPlacement{}, nil, false, errors.New("无法验证当前沙箱的虚拟机身份或配置，未执行操作")
	}
	return wslPlacement{Root: dir, DirectoryID: actual.DirectoryID, RegistrationID: actual.Configuration}, data, expected.Pending != "", nil
}

func (l limaLease) matches(actual limaLease) bool {
	next := l.Pending
	l.Pending = ""
	if l == actual {
		return true
	}
	l.Configuration = next
	return next != "" && l == actual
}

// Match Lima's VZ driver: memory is interpreted as a binary RAM size.
// Old templates can use other exact units, e.g. 4096MiB. Never round an
// unknown allocation to a value the user did not request.
func limaConfigResources(data []byte) (limaResources, error) {
	var doc map[string]any
	if err := yaml.Unmarshal(data, &doc); err != nil || doc["vmType"] != "vz" {
		return limaResources{}, ErrInvalid
	}
	cpus, _ := doc["cpus"].(int)
	size, _ := doc["memory"].(string)
	bytes, err := units.RAMInBytes(size)
	if cpus <= 0 || err != nil || bytes <= 0 || bytes%(1<<30) != 0 {
		return limaResources{}, errors.New("无法核实虚拟机的 CPU 或内存配置")
	}
	return limaResources{CPUs: cpus, MemoryGiB: int(bytes >> 30)}, nil
}

func (r *Runtime) installedLimaResources(sb *Sandbox) (limaResources, error) {
	_, data, _, err := r.ownedLimaConfig(sb)
	if err != nil {
		return limaResources{}, err
	}
	return limaConfigResources(data)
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
	resources, _, err := desiredLimaResources(sb)
	if err != nil {
		return err
	}
	config, err := limaTemplateFor(runtime.GOARCH, p.SSH, mounts, resources)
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
	if err := writeJSONAtomic(r.limaLeasePath(sb), l); err != nil {
		return err
	}
	actual, err := r.installedLimaResources(sb)
	if err != nil {
		return err
	}
	if actual != resources {
		return errors.New("新虚拟机资源与请求不一致，未启动")
	}
	return nil
}

func changeLimaMounts(original []byte, mounts string) ([]byte, error) {
	return changeLimaConfig(original, mounts, 0)
}

func changeLimaConfig(original []byte, mounts string, ssh int) ([]byte, error) {
	return changeLimaConfigFor(original, mounts, ssh, nil)
}

func changeLimaConfigFor(original []byte, mounts string, ssh int, resources *limaResources) ([]byte, error) {
	return updateLimaConfiguration(original, mounts, ssh, resources, false)
}

func updateLimaConfiguration(original []byte, mounts string, ssh int, resources *limaResources, coldARM bool) ([]byte, error) {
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
	if resources != nil {
		if resources.CPUs <= 0 || resources.MemoryGiB <= 0 {
			return nil, ErrInvalid
		}
		doc["cpus"] = resources.CPUs
		doc["memory"] = fmt.Sprintf("%dGiB", resources.MemoryGiB)
	}
	if ssh != 0 {
		if ssh < 1024 || ssh > 65535 {
			return nil, ErrInvalid
		}
		if coldARM {
			// Only upgrade an owned, stopped ARM guest. Do not replace
			// its SSH settings, relax key policy, or alter live sessions.
			control, ok := doc["ssh"].(map[string]any)
			if !ok || doc["arch"] != "aarch64" {
				return nil, ErrInvalid
			}
			for _, key := range []string{"loadDotSSHPubKeys", "forwardAgent"} {
				if value, set := control[key]; set && value != false {
					return nil, errors.New("无法核实虚拟机管理连接的密钥设置，请检查虚拟机配置")
				}
				control[key] = false
			}
			if _, set := control["overVsock"]; set {
				if _, valid := control["overVsock"].(bool); !valid {
					return nil, ErrInvalid
				}
			}
			control["overVsock"] = false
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
	p, b, pending, err := r.ownedLimaConfig(sb)
	if err != nil {
		return err
	}
	mounts, err := limaMounts(r.limaService, sb)
	if err != nil {
		return err
	}
	ports, err := r.Paths.LookupPorts(sb.ID)
	if err != nil {
		return err
	}
	configured, explicit, err := desiredLimaResources(sb)
	if err != nil {
		return err
	}
	var resize *limaResources
	if explicit {
		actual, err := limaConfigResources(b)
		if err != nil {
			return err
		}
		if actual != configured {
			resize = &configured
		}
	}
	next, err := updateLimaConfiguration(b, mounts, ports.SSH, resize, limaARMGuest && !live)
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
	same := bytes.Equal(normalized, next)
	if same && (!pending || live) {
		return nil
	}
	if live {
		return errors.New("请先停止虚拟机再更新资源、共享目录或端口规则")
	}
	old, original, err := limaLeaseFor(p.Root, sb)
	if err != nil || old.DirectoryID != p.DirectoryID || old.Configuration != p.RegistrationID {
		return ErrInvalid
	}
	saveLease := func(l limaLease) error { return writeJSONAtomic(r.limaLeasePath(sb), l) }
	if same {
		// A prior process stopped after publishing its transaction record.
		// The exact old or new digest was verified above. Finalize only
		// under the sandbox operation lock while the VM is stopped.
		return saveLease(old)
	}
	return commitLimaConfig(p.Root, sb, old, original, next, saveLease)
}

// Keep a verifiable owner across both rename boundaries. If writing the
// final lease fails, restore the old YAML unless a third party has changed
// the directory or config in the meantime. Never replace a guest disk.
func commitLimaConfig(dir string, sb *Sandbox, old limaLease, original, next []byte, save func(limaLease) error) error {
	staged := old
	staged.Pending = fmt.Sprintf("%x", sha256.Sum256(next))
	if err := save(staged); err != nil {
		return err
	}
	if err := replaceLimaConfig(dir, sb, old, next); err != nil {
		return errors.Join(err, save(old))
	}
	updated := old
	updated.Configuration = staged.Pending
	if err := save(updated); err != nil {
		if rollback := replaceLimaConfig(dir, sb, updated, original); rollback != nil {
			return errors.Join(err, rollback)
		}
		return errors.Join(err, save(old))
	}
	return nil
}

func replaceLimaConfig(dir string, sb *Sandbox, expected limaLease, data []byte) error {
	f, err := os.CreateTemp(dir, ".lee-lima-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	actual, _, err := limaLeaseFor(dir, sb)
	if err != nil || actual != expected {
		return errors.New("虚拟机目录或配置已变化，未覆盖配置")
	}
	return os.Rename(f.Name(), filepath.Join(dir, "lima.yaml"))
}
