package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// 这里放 Code Sandbox「出口代理」页里那两样跟网络有关、但和代理内核无关的东西：
// 目录映射（宿主机目录进沙箱）和端口映射（沙箱端口出到宿主机）。
// 两者都不落进 Sandbox 行，而是按沙箱 id 存在 settings 表里，
// 一个存 mounts:<id>，一个存 portmap:<id>。

// DirMount 是一条宿主机目录到沙箱路径的映射。
type DirMount struct {
	HostPath   string `json:"host_path"`
	GuestPath  string `json:"guest_path"`
	ReadOnly   bool   `json:"read_only"`
	RealSource string `json:"real_source,omitempty"`
	GrantID    string `json:"grant_id,omitempty"`
	SourceID   string `json:"source_id,omitempty"`
	// 下面两个是应用后的实际状态，不参与存储。
	Status string `json:"status,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// PortMap 是一条宿主机端口到沙箱端口的映射。
type PortMap struct {
	HostPort  int    `json:"host_port"`
	GuestPort int    `json:"guest_port"`
	Proto     string `json:"proto"`
	Status    string `json:"status,omitempty"`
	Detail    string `json:"detail,omitempty"`
}

const (
	mountsKey  = "mounts:"
	portMapKey = "portmap:"
)

// wslPath 把 Windows 路径换成沙箱里看到的 drvfs 路径。
// C:\Users\lee\x -> /mnt/c/Users/lee/x
func wslPath(hostPath string) (string, error) {
	if runtime.GOOS == "darwin" {
		return limaSharePath(hostPath)
	}
	p := strings.TrimSpace(hostPath)
	if p == "" {
		return "", errors.New("宿主机路径不能为空")
	}
	p = strings.ReplaceAll(p, `\`, "/")
	if strings.HasPrefix(p, "/") {
		return "", errors.New("宿主机路径要填 Windows 绝对路径，例如 C:\\Users\\lee\\work")
	}
	if len(p) < 3 || p[1:3] != ":/" || !strings.Contains("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", p[:1]) ||
		strings.ContainsAny(p[2:], ":\x00\n\r") {
		return "", errors.New("宿主机路径缺少盘符，例如 C:\\Users\\lee\\work")
	}
	for _, part := range strings.Split(p[3:], "/") {
		if strings.TrimRight(part, ". ") != part {
			return "", errors.New("宿主机目录路径含有歧义的名称")
		}
	}
	drive := strings.ToLower(p[:1])
	rest := strings.TrimPrefix(p[2:], "/")
	if rest == "" {
		return "/mnt/" + drive, nil
	}
	return "/mnt/" + drive + "/" + rest, nil
}

func shQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// DirMounts 返回这个沙箱配的目录映射，带上当前是否真的挂上了。
func (s *Service) DirMounts(id string) ([]DirMount, error) {
	sb, err := s.get(id)
	if err != nil {
		return nil, err
	}
	mounts, err := s.readMounts(sb.ID)
	if err != nil {
		return nil, err
	}
	observations := s.loadMountObservations(sb.ID)
	running, observeErr := s.runtime.preflightRunning(context.Background(), sb)
	desiredGuests := map[string]bool{}
	for i := range mounts {
		desiredGuests[path.Clean(mounts[i].GuestPath)] = true
		if observeErr != nil {
			mounts[i].Status, mounts[i].Detail = "failed", "无法确认 WSL 运行状态"
		} else if !running {
			mounts[i].Status = "pending"
			mounts[i].Detail = "沙箱没在运行，下次启动时挂载"
		} else {
			mounted, err := s.mountState(sb, mounts[i])
			if err != nil {
				mounts[i].Status = "failed"
				mounts[i].Detail = err.Error()
			} else if mounted {
				mounts[i].Status = "mounted"
				mounts[i].Detail = ""
			} else {
				mounts[i].Status = "pending"
				mounts[i].Detail = "等待自动恢复映射"
				if o, ok := observations[mounts[i].GuestPath]; ok && o.Status == "failed" {
					mounts[i].Status, mounts[i].Detail = "failed", o.Detail
				}
			}
		}
		if observed, ok := observations[path.Clean(mounts[i].GuestPath)]; ok &&
			observed.Status == "revoke_failed" && mounts[i].Status != "mounted" {
			mounts[i].Status = "failed"
			mounts[i].Detail = observed.Detail
		}
	}
	// 已从 desired 表删除但卸载失败的映射不能随删除消失：保留为异常 observed。
	for guest, observed := range observations {
		if desiredGuests[guest] || observed.Status == "mounted" {
			continue
		}
		mounts = append(mounts, DirMount{
			HostPath:   observed.HostPath,
			GuestPath:  observed.GuestPath,
			ReadOnly:   observed.ReadOnly,
			RealSource: observed.RealSource,
			Status:     observed.Status,
			Detail:     observed.Detail,
		})
	}
	return mounts, nil
}

func (s *Service) loadMounts(id string) []DirMount {
	mounts, _ := s.readMounts(id)
	return mounts
}

// The VZ template must not treat a failed read or damaged record as a
// deliberate request to remove all shares.
func (s *Service) readMounts(id string) ([]DirMount, error) {
	raw, err := s.Store.Setting(mountsKey + id)
	if err != nil {
		return nil, err
	}
	if raw == "" {
		return []DirMount{}, nil
	}
	var mounts []DirMount
	if err := json.Unmarshal([]byte(raw), &mounts); err != nil || mounts == nil {
		return nil, errors.New("目录映射记录无效，请检查已保存的映射")
	}
	return mounts, nil
}

// normalizeGuestMountPath rejects root/system mount targets. User data may
// only be mapped below ordinary workspace paths, never over the guest's own
// /etc, /usr, /mnt (Windows drvfs) or the managed /workspace root itself.
func normalizeGuestMountPath(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "\x00\r\n\\") {
		return "", errors.New("沙箱路径要是绝对路径，例如 /workspace/project")
	}
	clean := path.Clean(p)
	if usesLima && (clean == "/home/leeops" || strings.HasPrefix(clean, "/home/leeops/")) {
		return "", errors.New("不能将共享目录映射到虚拟机管理账户下")
	}
	if clean == "/" || clean == "/workspace" || clean == "/home" || clean == "/tmp" || clean == "/data" {
		return "", fmt.Errorf("不能把宿主目录挂到 %s，请选它下面的子目录", clean)
	}
	for _, blocked := range []string{"/mnt", "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/proc", "/sys", "/dev", "/root", "/boot", "/run", "/var", "/opt", "/workspace/.ssh", "/workspace/.claude", "/home/workspace/.ssh", "/home/workspace/.claude"} {
		if clean == blocked || strings.HasPrefix(clean, blocked+"/") {
			return "", fmt.Errorf("沙箱路径 %s 属于系统目录，不允许映射宿主目录", clean)
		}
	}
	return clean, nil
}

// validateHostMountPath rejects a drive root or the Windows directory tree:
// a project mapping must point at a specific user folder.
func validateHostMountPath(host string) (string, error) {
	if runtime.GOOS == "darwin" {
		if _, e := limaSharePath(host); e != nil {
			return "", e
		}
		return host, nil
	}
	clean := filepath.Clean(strings.TrimSpace(host))
	abs, err := filepath.Abs(clean)
	if err != nil {
		return "", err
	}
	if filepath.Dir(abs) == abs {
		return "", errors.New("不能直接映射整个磁盘根目录，请选具体项目文件夹")
	}
	winRoot := os.Getenv("SystemRoot")
	if winRoot == "" {
		winRoot = `C:\Windows`
	}
	if strings.EqualFold(abs, filepath.Clean(winRoot)) || strings.HasPrefix(strings.ToLower(abs), strings.ToLower(filepath.Clean(winRoot))+string(filepath.Separator)) {
		return "", errors.New("不能映射 Windows 系统目录")
	}
	return clean, nil
}

func (s *Service) saveMounts(id string, mounts []DirMount) error {
	if mounts == nil {
		mounts = []DirMount{}
	}
	data, err := json.Marshal(mounts)
	if err != nil {
		return err
	}
	return s.Store.SetSetting(mountsKey+id, string(data))
}

// SetDirMounts 整表覆盖目录映射：先校验，再存，沙箱在跑就顺手挂上。
func (s *Service) SetDirMounts(id string, mounts []DirMount) ([]DirMount, error) {
	return s.setDirMounts(id, mounts, nil)
}

func (s *Service) setDirMounts(id string, mounts []DirMount, confirm mountConfirmation) ([]DirMount, error) {
	sb, err := s.lookupSandbox(id)
	if err != nil {
		return nil, err
	}
	unlock, err := s.acquireSandboxOpLock(sb.ID, "save-mounts", "")
	if err != nil {
		return nil, err
	}
	defer unlock()
	sb, err = s.Store.GetSandbox(sb.ID)
	if err != nil {
		return nil, err
	}
	var running bool
	if usesLima {
		if err := s.runtime.checkLimaMountEdit(context.Background(), sb); err != nil {
			return nil, err
		}
	} else {
		running, err = s.runtime.preflightRunning(context.Background(), sb)
		if err != nil {
			return nil, fmt.Errorf("未确认 WSL 运行状态，映射未更改：%w", err)
		}
	}
	seen := map[string]bool{}
	clean := make([]DirMount, 0, len(mounts))
	for _, m := range mounts {
		host := strings.TrimSpace(m.HostPath)
		guest := strings.TrimSpace(m.GuestPath)
		if host == "" && guest == "" {
			continue
		}
		if host == "" || guest == "" {
			return nil, errors.New("目录映射要同时填宿主机路径和沙箱路径")
		}
		if _, err := wslPath(host); err != nil {
			return nil, err
		}
		host, err = validateHostMountPath(host)
		if err != nil {
			return nil, err
		}
		guest, err = normalizeGuestMountPath(guest)
		if err != nil {
			return nil, err
		}
		for target := range seen {
			if guest == target || strings.HasPrefix(target, guest+"/") || strings.HasPrefix(guest, target+"/") {
				return nil, fmt.Errorf("沙箱映射路径重复或重叠：%s", guest)
			}
		}
		seen[guest] = true
		if runtime.GOOS == "darwin" {
			for _, other := range clean {
				if pathWithin(other.HostPath, host) || pathWithin(host, other.HostPath) {
					return nil, errors.New("请勿重复或嵌套共享同一个 Mac 目录")
				}
			}
		}
		realSource, sourceID, err := checkedMountDirectory(host)
		if err != nil {
			return nil, err
		}
		clean = append(clean, DirMount{
			HostPath:   host,
			GuestPath:  guest,
			ReadOnly:   m.ReadOnly,
			RealSource: realSource,
			SourceID:   sourceID,
		})
	}
	if usesLima {
		// Check the proposed selection, not the old table: a conflicting
		// legacy entry must remain removable even when its source is gone.
		if err := checkLimaMountSet(clean); err != nil {
			return nil, err
		}
	}
	oldMounts, err := s.readMounts(sb.ID)
	if err != nil {
		return nil, err
	}
	if confirm != nil {
		if err := confirm(sb, mounts, oldMounts, clean); err != nil {
			return nil, err
		}
	}
	if usesLima {
		// The native confirmation can remain open while a stale instance
		// resumes. Verify again before writing even the first grant.
		if err := s.runtime.checkLimaMountEdit(context.Background(), sb); err != nil {
			return nil, err
		}
		if err := checkLimaMountSet(clean); err != nil {
			return nil, err
		}
	}
	if limaARMGuest {
		// The confirmed set above includes every selected directory and its
		// current filesystem identity. Revoke removed grants in the same write.
		if err := s.replaceConfirmedArmMounts(sb.ID, clean); err != nil {
			return nil, err
		}
	} else {
		for i, m := range clean {
			real, grant, e := s.authorizeExplicitMountSource(sb.ID, m.HostPath)
			if e != nil {
				return nil, e
			}
			if grant == nil || real != m.RealSource {
				return nil, errors.New("宿主目录已变更，请重新选择")
			}
			if usesLima {
				if current, e := mountDirectoryID(real); e != nil || current != m.SourceID {
					return nil, errors.New("宿主目录已变更，请重新选择")
				}
			}
			clean[i].GrantID = grant.ID
		}
		if err := s.saveMounts(sb.ID, clean); err != nil {
			return nil, err
		}
	}
	// Running tools cannot retain grants from a prior directory table.
	s.closeMCP(sb.ID)
	if running {
		// 挂载失败不该让保存整体失败：把它记在每条映射的 status 上给前端看；
		// 从新表里删掉的旧挂载必须先真正卸载，不能留下可读写的残留。
		s.reconcileMounts(sb, oldMounts, clean)
	} else {
		for _, m := range oldMounts {
			if !seen[m.GuestPath] {
				s.clearMountObservation(sb.ID, m.GuestPath)
			}
		}
	}
	return s.DirMounts(sb.ID)
}

// ApplyDirMounts 把已存的映射重新挂一遍（沙箱启动后、改完设置后都能调）。
func (s *Service) ApplyDirMounts(id string) ([]DirMount, error) {
	sb, err := s.lookupSandbox(id)
	if err != nil {
		return nil, err
	}
	unlock, err := s.acquireSandboxOpLock(sb.ID, "apply-mounts", "")
	if err != nil {
		return nil, err
	}
	defer unlock()
	sb, err = s.Store.GetSandbox(sb.ID)
	if err != nil {
		return nil, err
	}
	if running, e := s.runtime.preflightRunning(context.Background(), sb); !running || e != nil {
		return nil, errors.New("沙箱没在运行，先启动再应用映射")
	}
	mounts, err := s.readMounts(sb.ID)
	if err != nil {
		return nil, err
	}
	if usesLima {
		if err := checkLimaMountSet(mounts); err != nil {
			return nil, err
		}
	}
	s.applyMountsContext(context.Background(), sb, mounts)
	return s.DirMounts(sb.ID)
}

// reconcileMounts unmounts mappings removed from the desired table, then
// applies the desired ones. Each mount is verified before it is reported OK.
func (s *Service) reconcileMounts(sb *Sandbox, oldMounts, next []DirMount) {
	keep := map[string]string{}
	for _, m := range next {
		keep[path.Clean(m.GuestPath)] = m.RealSource
	}
	for _, m := range oldMounts {
		g := path.Clean(m.GuestPath)
		if retained, ok := keep[g]; ok && retained == m.RealSource {
			continue
		}
		if _, err := s.guestMount(context.Background(), sb, m, "remove"); err != nil {
			// desired 已删除，但卸载失败必须保留异常 observed，不能静默吞掉。
			s.recordMountObservation(sb, m, "revoke_failed", err.Error())
			continue
		}
		s.clearMountObservation(sb.ID, g)
	}
	s.applyMountsContext(context.Background(), sb, next)
}

// PortMaps 返回端口映射表和每条当前状态。
func (s *Service) PortMaps(id string) ([]PortMap, error) {
	sb, err := s.get(id)
	if err != nil {
		return nil, err
	}
	maps := s.loadPortMaps(sb.ID)
	observations := s.loadPortObservations(sb.ID)
	s.forwardMu.Lock()
	active := s.forwards[sb.ID]
	s.forwardMu.Unlock()
	desiredPorts := map[int]bool{}
	for i := range maps {
		desiredPorts[maps[i].HostPort] = true
		maps[i].Status = "pending"
		maps[i].Detail = "沙箱没在运行，下次启动时生效"
		if observed, ok := observations[maps[i].HostPort]; ok && observed.Status == "degraded" {
			maps[i].Status = "degraded"
			maps[i].Detail = observed.Detail
		} else if observed, ok := observations[maps[i].HostPort]; ok && observed.Status == "failed" {
			maps[i].Status = "failed"
			maps[i].Detail = observed.Detail
		}
		if !s.runtime.Running(sb) {
			continue
		}
		if active != nil && active[maps[i].HostPort] != nil {
			maps[i].Status = "listening"
			maps[i].Detail = fmt.Sprintf("127.0.0.1:%d → 沙箱 %d", maps[i].HostPort, maps[i].GuestPort)
		} else if maps[i].Status != "degraded" && maps[i].Status != "failed" {
			maps[i].Status = "failed"
			maps[i].Detail = "监听没起来，点“应用映射”重试"
		}
	}
	for port, observed := range observations {
		if desiredPorts[port] || observed.Status == "listening" {
			continue
		}
		maps = append(maps, PortMap{
			HostPort:  port,
			GuestPort: observed.GuestPort,
			Status:    observed.Status,
			Detail:    observed.Detail,
		})
	}
	return maps, nil
}

func (s *Service) loadPortMaps(id string) []PortMap {
	raw, err := s.Store.Setting(portMapKey + id)
	if err != nil || strings.TrimSpace(raw) == "" {
		return []PortMap{}
	}
	var maps []PortMap
	if err := json.Unmarshal([]byte(raw), &maps); err != nil {
		return []PortMap{}
	}
	if maps == nil {
		return []PortMap{}
	}
	return maps
}

// SetPortMaps 整表覆盖端口映射，沙箱在跑就立刻重开监听。
func (s *Service) SetPortMaps(id string, maps []PortMap) ([]PortMap, error) {
	sb, err := s.get(id)
	if err != nil {
		return nil, err
	}
	seen := map[int]bool{}
	clean := make([]PortMap, 0, len(maps))
	for _, m := range maps {
		if m.HostPort == 0 && m.GuestPort == 0 {
			continue
		}
		if m.HostPort < 1 || m.HostPort > 65535 || m.GuestPort < 1 || m.GuestPort > 65535 {
			return nil, errors.New("端口要在 1-65535 之间")
		}
		proto := strings.ToLower(strings.TrimSpace(m.Proto))
		if proto == "" {
			proto = "tcp"
		}
		if proto != "tcp" {
			return nil, errors.New("端口映射目前只支持 tcp")
		}
		if seen[m.HostPort] {
			return nil, fmt.Errorf("宿主端口重复：%d", m.HostPort)
		}
		seen[m.HostPort] = true
		clean = append(clean, PortMap{HostPort: m.HostPort, GuestPort: m.GuestPort, Proto: proto})
	}
	// 沙箱里那个端口上要是没有服务，映射出来就是个连不上的洞：
	// 与其让人以为“端口映射坏了”，不如当场说清楚。
	if s.runtime.Running(sb) && len(clean) > 0 {
		guestIP, err := s.guestIP(sb)
		if err == nil {
			for _, m := range clean {
				conn, err := net.DialTimeout("tcp", net.JoinHostPort(guestIP, strconv.Itoa(m.GuestPort)), 2*time.Second)
				if err != nil {
					return nil, fmt.Errorf("沙箱里 %d 端口没有服务在监听，映射过去也连不上；先在沙箱里把服务起起来", m.GuestPort)
				}
				conn.Close()
			}
		}
	}
	data, err := json.Marshal(clean)
	if err != nil {
		return nil, err
	}
	if err := s.Store.SetSetting(portMapKey+sb.ID, string(data)); err != nil {
		return nil, err
	}
	if s.runtime.Running(sb) {
		if err := s.applyPortMaps(sb); err != nil {
			return nil, err
		}
	}
	return s.PortMaps(sb.ID)
}

// forward 是一条正在跑的端口转发。
type forward struct {
	ln        net.Listener
	done      chan struct{}
	once      sync.Once
	guestIP   string
	guestPort int
	proto     string

	connMu sync.Mutex
	conns  []net.Conn
	wg     sync.WaitGroup
}

func (f *forward) Close() {
	f.once.Do(func() {
		close(f.done)
		if f.ln != nil {
			_ = f.ln.Close()
		}
		f.connMu.Lock()
		conns := append([]net.Conn(nil), f.conns...)
		f.connMu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
	})
}

// closeAndDrain closes the listener and accepted connections, then waits for
// forwarding goroutines to exit. A timeout is an explicit degraded condition:
// the old listener is gone, but a blocked upstream copy did not terminate in
// the bounded window.
func closeAndDrainForward(f *forward, timeout time.Duration) error {
	if f == nil {
		return nil
	}
	f.Close()
	done := make(chan struct{})
	go func() {
		f.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-time.After(timeout):
		return fmt.Errorf("旧端口转发连接未在 %s 内全部撤销", timeout)
	}
}

// ReapplyPortMaps 按已存的表把监听重开一遍，不动表本身。
func (s *Service) ReapplyPortMaps(id string) ([]PortMap, error) {
	sb, err := s.get(id)
	if err != nil {
		return nil, err
	}
	if !s.runtime.Running(sb) {
		return nil, errors.New("沙箱没在运行，先启动再应用映射")
	}
	if err := s.applyPortMaps(sb); err != nil {
		return nil, err
	}
	return s.PortMaps(sb.ID)
}

// StartPortMaps 在沙箱启动后把监听拉起来（内部用）。
func (s *Service) StartPortMaps(id string) error {
	sb, err := s.get(id)
	if err != nil {
		return err
	}
	return s.applyPortMaps(sb)
}

// StopPortMaps 关掉这个沙箱的所有监听（停止、删除沙箱时用）。
func (s *Service) StopPortMaps(id string) {
	_ = s.drainSandboxForwards(id)
}

// Retain timed-out listeners so that a retry actually waits for their
// outstanding forwarding goroutines, even after the guest has stopped.
func (s *Service) drainSandboxForwards(id string) error {
	s.forwardMu.Lock()
	active := s.forwards[id]
	delete(s.forwards, id)
	pending := s.drainingForwards[id]
	delete(s.drainingForwards, id)
	s.forwardMu.Unlock()
	var errs []error
	drain := func(port int, f *forward) {
		if err := closeAndDrainForward(f, 500*time.Millisecond); err != nil {
			if port != 0 {
				s.recordPortObservation(id, port, f.guestPort, "degraded", err.Error())
			}
			s.forwardMu.Lock()
			if s.drainingForwards == nil {
				s.drainingForwards = make(map[string][]*forward)
			}
			s.drainingForwards[id] = append(s.drainingForwards[id], f)
			s.forwardMu.Unlock()
			errs = append(errs, err)
		}
	}
	for port, f := range active {
		drain(port, f)
	}
	for _, f := range pending {
		drain(0, f)
	}
	return errors.Join(errs...)
}

// applyPortMaps 事务性重建转发：未变化的监听保留；只有被替换/删除的旧
// forward 会先关闭并等待连接撤销。新绑定失败时回滚本次新建的 listener，
// 已替换端口的旧连接无法恢复时写入 degraded observed，而不是假装全部生效。
func (s *Service) applyPortMaps(sb *Sandbox) error {
	maps := s.loadPortMaps(sb.ID)
	if len(maps) == 0 {
		s.StopPortMaps(sb.ID)
		s.savePortEffective(sb.ID, maps, false, "")
		return nil
	}
	guestIP, err := s.guestIP(sb)
	if err != nil {
		return err
	}

	s.forwardMu.Lock()
	old := s.forwards[sb.ID]
	if old == nil {
		old = map[int]*forward{}
	}
	s.forwardMu.Unlock()

	next := map[int]*forward{}
	created := map[int]*forward{}
	var firstErr error
	recordErr := func(m PortMap, err error) {
		if firstErr == nil {
			firstErr = err
		}
		s.recordPortObservation(sb.ID, m.HostPort, m.GuestPort, "failed", err.Error())
	}

	for _, m := range maps {
		if existing := old[m.HostPort]; existing != nil &&
			existing.guestPort == m.GuestPort && existing.guestIP == guestIP && existing.proto == m.Proto {
			next[m.HostPort] = existing
			s.clearPortObservation(sb.ID, m.HostPort)
			continue
		}
		if existing := old[m.HostPort]; existing != nil {
			if drainErr := closeAndDrainForward(existing, 750*time.Millisecond); drainErr != nil {
				s.recordPortObservation(sb.ID, m.HostPort, m.GuestPort, "degraded", drainErr.Error())
				if firstErr == nil {
					firstErr = drainErr
				}
			}
		}
		ln, listenErr := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(m.HostPort))
		if listenErr != nil {
			for p, f := range created {
				_ = closeAndDrainForward(f, 250*time.Millisecond)
				delete(created, p)
				delete(next, p)
			}
			recordErr(m, fmt.Errorf("宿主端口 %d 监听不了：%w", m.HostPort, listenErr))
			continue
		}
		f := &forward{
			ln:        ln,
			done:      make(chan struct{}),
			guestIP:   guestIP,
			guestPort: m.GuestPort,
			proto:     m.Proto,
		}
		next[m.HostPort] = f
		created[m.HostPort] = f
		f.wg.Add(1)
		go func() { defer f.wg.Done(); s.serveForward(f, guestIP, m.GuestPort) }()
		s.clearPortObservation(sb.ID, m.HostPort)
	}

	for port, f := range old {
		if next[port] != nil {
			continue
		}
		if drainErr := closeAndDrainForward(f, 750*time.Millisecond); drainErr != nil {
			s.recordPortObservation(sb.ID, port, f.guestPort, "degraded", drainErr.Error())
			if firstErr == nil {
				firstErr = drainErr
			}
		}
	}

	if firstErr != nil {
		// A failed transaction must not activate a subset of newly bound
		// listeners. Close everything this attempt created; unchanged listeners
		// remain in next. Replaced old forwards that could not be drained are
		// already persisted as degraded observations.
		for port, f := range created {
			_ = closeAndDrainForward(f, 250*time.Millisecond)
			delete(next, port)
		}
	}

	s.forwardMu.Lock()
	s.forwards[sb.ID] = next
	s.forwardMu.Unlock()

	if firstErr != nil {
		s.savePortEffective(sb.ID, maps, true, firstErr.Error())
		return firstErr
	}
	s.savePortEffective(sb.ID, maps, false, "")
	return nil
}

func (s *Service) serveForward(f *forward, guestIP string, guestPort int) {
	for {
		f.wg.Add(1)
		conn, err := f.ln.Accept()
		if err != nil {
			f.wg.Done()
			select {
			case <-f.done:
				return
			default:
				time.Sleep(100 * time.Millisecond)
				continue
			}
		}
		f.connMu.Lock()
		select {
		case <-f.done:
			f.connMu.Unlock()
			_ = conn.Close()
			f.wg.Done()
			return
		default:
		}
		f.conns = append(f.conns, conn)
		f.connMu.Unlock()
		go func(c net.Conn) {
			defer f.wg.Done()
			defer func() {
				f.connMu.Lock()
				for i, existing := range f.conns {
					if existing == c {
						f.conns = append(f.conns[:i], f.conns[i+1:]...)
						break
					}
				}
				f.connMu.Unlock()
			}()
			defer c.Close()
			up, err := net.DialTimeout("tcp", net.JoinHostPort(guestIP, strconv.Itoa(guestPort)), 5*time.Second)
			if err != nil {
				return
			}
			defer up.Close()
			f.connMu.Lock()
			select {
			case <-f.done:
				f.connMu.Unlock()
				return
			default:
			}
			f.conns = append(f.conns, up)
			f.connMu.Unlock()
			defer func() {
				f.connMu.Lock()
				for i, existing := range f.conns {
					if existing == up {
						f.conns = append(f.conns[:i], f.conns[i+1:]...)
						break
					}
				}
				f.connMu.Unlock()
			}()
			f.wg.Add(1)
			go func() {
				defer f.wg.Done()
				_, _ = io.Copy(up, c)
				_ = up.(*net.TCPConn).CloseWrite()
			}()
			_, _ = io.Copy(c, up)
			_ = c.(*net.TCPConn).CloseWrite()
		}(conn)
	}
}

// guestIP 拿沙箱自己的地址，转发要连到它上面去。
func (s *Service) guestIP(sb *Sandbox) (string, error) {
	out, err := s.runtime.Script(sb, "hostname -I 2>/dev/null | awk '{print $1}'\n")
	if err != nil {
		return "", fmt.Errorf("取沙箱地址失败：%v", err)
	}
	ip := strings.TrimSpace(out)
	if net.ParseIP(ip) == nil {
		return "", errors.New("取不到沙箱地址（hostname -I 没给结果）")
	}
	return ip, nil
}

// GuestListeningPorts 列出沙箱里正在监听的 tcp 端口，给“端口映射”当候选。
func (s *Service) GuestListeningPorts(id string) ([]int, error) {
	sb, err := s.get(id)
	if err != nil {
		return nil, err
	}
	if !s.runtime.Running(sb) {
		return []int{}, nil
	}
	out, err := s.runtime.Script(sb, "ss -ltnH 2>/dev/null | awk '{print $4}' | sed 's/.*://' | sort -un\n")
	if err != nil {
		return nil, err
	}
	seen := map[int]bool{}
	ports := []int{}
	for _, line := range strings.Split(out, "\n") {
		n, err := strconv.Atoi(strings.TrimSpace(line))
		if err != nil || n <= 0 || n > 65535 || seen[n] {
			continue
		}
		seen[n] = true
		ports = append(ports, n)
	}
	sort.Ints(ports)
	return ports, nil
}
