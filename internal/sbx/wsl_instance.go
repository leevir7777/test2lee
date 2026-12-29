package sbx

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/leevir7777/Lee-sandbox/internal/wsl2"
)

func (r *Runtime) saveWSLPlacement(id string, p wslPlacement) error {
	if r.wslStore == nil {
		return nil
	}
	return r.wslStore.SetSettingsAtomic(map[string]string{wslPlacementPrefix + id: jsonText(p)})
}

func wslImportSpace(size int64) uint64 {
	return max(minWSLFree, uint64(size)+(128<<20))
}

// The inventory can change after a root is selected or a failed import is
// retried. Check again before reserving even the first directory.
func (r *Runtime) checkWSLImportLocation(root, id string, need uint64) error {
	d := r.Paths.validateWSLRoot(root, need)
	if d.Available {
		d = d.withRegistrations(r.storageRegistrations())
	}
	if !d.Available {
		return errors.New(d.Reason)
	}
	return wslDestinationVacant(r.Paths, root, id)
}

func (r *Runtime) importWSLAt(sb *Sandbox, image string) error {
	p, _, err := r.storedWSLPlacement(sb.ID)
	if err != nil {
		return err
	}
	st, err := os.Stat(image)
	if err != nil || !st.Mode().IsRegular() || strings.EqualFold(filepath.Ext(image), ".vhdx") {
		return errors.New("WSL 安装需要有效的 rootfs 归档，不能接管外部虚拟磁盘")
	}
	if err := r.checkWSLImportLocation(p.Root, sb.ID, wslImportSpace(st.Size())); err != nil {
		return err
	}
	path := wslInstanceDir(p.Root, sb.ID)
	if err := os.MkdirAll(p.Root, 0700); err != nil {
		return fmt.Errorf("创建 WSL 存储目录失败：%w", err)
	}
	if _, err := inspectWSLDirectory(p.Root); err != nil {
		return err
	}
	// Reserve a unique directory, never importing over a pre-existing tree.
	box := filepath.Join(p.Root, sb.ID)
	if strings.EqualFold(p.Root, r.Paths.RuntimesDir()) {
		err = os.MkdirAll(box, 0700)
	} else {
		err = os.Mkdir(box, 0700)
	}
	if err != nil {
		return fmt.Errorf("无法保留 WSL 沙箱专用目录：%w", err)
	}
	if _, err := inspectWSLDirectory(box); err != nil {
		return err
	}
	parent := filepath.Dir(path)
	if err := os.MkdirAll(parent, 0700); err != nil {
		return err
	}
	if _, err := inspectWSLDirectory(parent); err != nil {
		return err
	}
	if err := os.Mkdir(path, 0700); err != nil {
		return fmt.Errorf("WSL 目标目录被占用：%w", err)
	}
	id, err := wslDirIdentity(path)
	if err != nil {
		return err
	}
	p.DirectoryID, p.RegistrationID = id, ""
	if err := r.saveWSLPlacement(sb.ID, p); err != nil {
		return err
	}
	if items, err := os.ReadDir(path); err != nil || len(items) != 0 {
		return errors.New("WSL 目标目录已被其他程序使用")
	}
	if out, err := wsl2.Import(sb.DistroName(), path, image); err != nil {
		return fmt.Errorf("sbx: import distribution: %w: %s", err, strings.TrimSpace(out))
	}
	verified, err := r.registeredPlacement(sb)
	if err != nil {
		return fmt.Errorf("导入后的 WSL 安装位置验证失败，已保留原始目录：%w", err)
	}
	return r.saveWSLPlacement(sb.ID, verified)
}

// An old installation can use a previous Local root. Recognize its full
// sandbox-specific suffix before pinning that path. Never infer ownership
// from a WSL name alone, or by consulting the current global default.
func (r *Runtime) registeredPlacement(sb *Sandbox) (wslPlacement, error) {
	if usesLima && r.limaService != nil {
		return r.limaPlacement(sb)
	}
	p, bound, err := r.storedWSLPlacement(sb.ID)
	if err != nil {
		return p, err
	}
	all, err := r.registrations()
	if err != nil {
		return p, errors.New("无法读取 WSL 注册路径，未操作发行版")
	}
	entry, found, err := wslRegistrationFor(all, sb)
	if err != nil || !found {
		return p, errors.New("无法确认此 WSL2 发行版的注册身份")
	}
	return checkWSLRegistration(sb, p, bound, entry, all)
}

// Use the same snapshot for inventory, ownership and overlap checks. Older
// installations may have a previous root but must still own the exact suffix.
func checkWSLRegistration(sb *Sandbox, p wslPlacement, bound bool, entry wsl2.Distro, all []wsl2.Distro) (wslPlacement, error) {
	if entry.Version != 2 || entry.RegistrationID == "" || !wsl2.SameWSLDistroName(entry.Name, sb.DistroName()) {
		return p, errors.New("无法确认此 WSL2 发行版的注册身份")
	}
	path, err := localWSLPath(entry.BasePath, false)
	if err != nil {
		return p, err
	}
	if !bound {
		p.Root = filepath.Dir(filepath.Dir(filepath.Dir(path)))
	} else if p.DirectoryID == "" {
		return p, errors.New("此 WSL 安装尚无已核实的目录身份，未改动磁盘")
	}
	if !strings.EqualFold(path, wslInstanceDir(p.Root, sb.ID)) {
		return p, errors.New("实际 WSL 注册路径与沙箱专用目录不匹配，未改动磁盘")
	}
	if p.RegistrationID != "" && !strings.EqualFold(p.RegistrationID, entry.RegistrationID) {
		return p, errors.New("同名 WSL 发行版已被替换，未改动磁盘")
	}
	for _, other := range all {
		if other.RegistrationID != entry.RegistrationID && (wslWithin(path, other.BasePath) || wslWithin(other.BasePath, path)) {
			return p, errors.New("WSL 存储与其他发行版重叠，未改动磁盘")
		}
	}
	actual, err := wslDirIdentity(path)
	if err != nil {
		return p, err
	}
	if p.DirectoryID != "" && actual != p.DirectoryID {
		return p, errors.New("WSL 安装目录已被替换，未改动磁盘")
	}
	p.DirectoryID, p.RegistrationID = actual, entry.RegistrationID
	return p, nil
}

func checkWSLLeaf(p wslPlacement, id string, registered bool) error {
	path := wslInstanceDir(p.Root, id)
	if _, err := inspectWSLDirectory(path); err != nil {
		return err
	}
	entries, err := os.ReadDir(path)
	if errors.Is(err, os.ErrNotExist) && !registered {
		return nil
	}
	if err != nil {
		return errors.New("无法确认 WSL 磁盘目录内容")
	}
	if p.DirectoryID != "" {
		if actual, e := wslDirIdentity(path); e != nil || actual != p.DirectoryID {
			return errors.New("WSL 安装目录身份已变化")
		}
	}
	for _, e := range entries {
		if !registered || !strings.EqualFold(e.Name(), "ext4.vhdx") || !e.Type().IsRegular() {
			return fmt.Errorf("WSL 位置含有未确认归属的文件，已保留 %s", path)
		}
	}
	return nil
}

// Only these dedicated subdirectories may be emptied by WSL unregister.
// Custom trees never enter the runtime's recursive cleanup or move-aside list.
func (r *Runtime) preflightWSLRemoval(sb *Sandbox, registered bool) (wslPlacement, error) {
	p, _, err := r.storedWSLPlacement(sb.ID)
	if err != nil {
		return p, err
	}
	if registered {
		p, err = r.registeredPlacement(sb)
		if err != nil {
			return p, err
		}
	} else {
		all, err := r.registrations()
		if err != nil {
			return p, errors.New("无法确认 WSL 已注销，未清理目录")
		}
		for _, entry := range all {
			if wsl2.SameWSLDistroName(entry.Name, sb.DistroName()) || wslWithin(filepath.Join(p.Root, sb.ID), entry.BasePath) || wslWithin(r.Paths.RuntimeDir(sb.ID), entry.BasePath) {
				return p, errors.New("WSL 注册记录仍占用该路径，未清理目录")
			}
		}
	}
	if err := checkWSLLeaf(p, sb.ID, registered); err != nil {
		return p, err
	}
	// Even for a custom disk, a foreign VHD or sibling must never be removed
	// by the ordinary host metadata cleanup under Local/runtimes.
	built := r.Paths.RuntimesDir()
	if !strings.EqualFold(built, p.Root) {
		if err := checkWSLLeaf(wslPlacement{Root: built}, sb.ID, false); err != nil {
			return p, err
		}
	}
	parent := filepath.Join(built, sb.ID, "wsl-instances")
	if entries, e := os.ReadDir(filepath.Dir(parent)); e == nil {
		for _, entry := range entries {
			name := strings.ToLower(entry.Name())
			if name == "wsl-instances" && entry.IsDir() || entry.Type().IsRegular() && (name == "ports.json" || name == "hold.pid" || name == "hold.pid.owner") {
				continue
			}
			return p, errors.New("本机运行目录含有未确认归属的文件，已保留")
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return p, e
	}
	if entries, e := os.ReadDir(parent); e == nil {
		for _, entry := range entries {
			if !strings.EqualFold(entry.Name(), "instance-0") || !entry.IsDir() {
				return p, errors.New("本机运行目录含有不属于该沙箱的 WSL 文件")
			}
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return p, e
	}
	if registered {
		if err := r.saveWSLPlacement(sb.ID, p); err != nil {
			return p, err
		}
	}
	return p, nil
}

func (r *Runtime) finishWSLRemoval(sb *Sandbox, p wslPlacement) error {
	if err := checkWSLLeaf(p, sb.ID, false); err != nil {
		return err
	}
	if p.DirectoryID != "" && !strings.EqualFold(p.Root, r.Paths.RuntimesDir()) {
		path := wslInstanceDir(p.Root, sb.ID)
		// Never delete files or recursively clean user-selected locations.
		// Unregister owns the virtual disk. Only empty directories are eligible.
		for _, dir := range []string{path, filepath.Dir(path), filepath.Dir(filepath.Dir(path))} {
			nearest, err := inspectWSLDirectory(dir)
			if err != nil {
				return err
			}
			if nearest == dir {
				if entries, e := os.ReadDir(dir); e != nil || len(entries) != 0 {
					break
				}
				if err := os.Remove(dir); err != nil && !errors.Is(err, os.ErrNotExist) {
					return err
				}
			}
		}
	}
	return nil
}

func (r *Runtime) checkRebuildWSLStorage(sb *Sandbox, registered bool) error {
	return r.checkRebuildWSLSpace(sb, registered, minWSLFree)
}

func (r *Runtime) checkRebuildWSLSpace(sb *Sandbox, registered bool, need uint64) error {
	if r.wslStore == nil {
		return nil
	}
	p, _, err := r.storedWSLPlacement(sb.ID)
	if registered {
		p, err = r.registeredPlacement(sb)
	}
	if err != nil {
		return err
	}
	d := r.Paths.validateWSLRoot(p.Root, need)
	if d.Available && !registered {
		// For registered guests, registeredPlacement already checked
		// ownership and overlap against one registration snapshot.
		d = d.withRegistrations(r.storageRegistrations())
	}
	if !d.Available {
		return fmt.Errorf("原 WSL 安装位置不可用，未开始重建：%s", d.Reason)
	}
	if err := checkWSLLeaf(p, sb.ID, registered); err != nil {
		return err
	}
	if !strings.EqualFold(p.Root, r.Paths.RuntimesDir()) {
		box := filepath.Join(p.Root, sb.ID)
		for _, child := range []string{"wsl-instances", "instance-0"} {
			entries, e := os.ReadDir(box)
			if errors.Is(e, os.ErrNotExist) {
				break
			}
			if e != nil || p.DirectoryID == "" || len(entries) > 1 || (len(entries) == 1 && (!strings.EqualFold(entries[0].Name(), child) || !entries[0].IsDir())) {
				return errors.New("原 WSL 沙箱位置包含未确认归属的内容，未开始重建")
			}
			box = filepath.Join(box, child)
		}
	}
	return nil
}
