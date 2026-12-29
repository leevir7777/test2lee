package sbx

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf16"

	"golang.org/x/sys/windows"
)

func localWSLPath(input string, driveChoice bool) (string, error) {
	raw := filepath.FromSlash(input)
	if len(raw) < 3 || raw[1] != ':' || raw[2] != '\\' || !((raw[0] >= 'a' && raw[0] <= 'z') || (raw[0] >= 'A' && raw[0] <= 'Z')) {
		return "", errors.New("请输入本机固定磁盘的绝对目录，例如 D:\\LeeSandbox\\WSL")
	}
	for _, ch := range raw[3:] {
		if ch < 32 || strings.ContainsRune(":*?\"<>|", ch) {
			return "", errors.New("WSL 目录包含无效字符")
		}
	}
	for _, part := range strings.Split(raw[3:], "\\") {
		if part != "" && (!filepath.IsLocal(part) || strings.TrimRight(part, " .") != part || part == ".") {
			return "", errors.New("WSL 目录不能使用上级路径、保留名、末尾点或末尾空格")
		}
	}
	path := filepath.Clean(strings.ToUpper(raw[:1]) + raw[1:])
	if len(path) == 3 && driveChoice {
		path = filepath.Join(path, "LeeSandbox", "WSL")
	}
	return path, nil
}

func fixedWSLVolume(drive string) bool {
	p, err := windows.UTF16PtrFromString(drive)
	return err == nil && windows.GetDriveType(p) == windows.DRIVE_FIXED
}

func wslFixedVolumes() []string {
	mask, err := windows.GetLogicalDrives()
	if err != nil {
		return nil
	}
	var roots []string
	for i := 0; i < 26; i++ {
		drive := string(rune('A'+i)) + ":\\"
		if mask&(1<<i) != 0 && fixedWSLVolume(drive) {
			roots = append(roots, drive)
		}
	}
	return roots
}

// Walk from the volume down. Never query a child through a junction, symlink
// or mounted directory, even on deletion. Missing components are permitted.
func inspectWSLDirectory(path string) (string, error) {
	path, err := localWSLPath(path, false)
	if err != nil {
		return "", err
	}
	current := path[:3]
	if !fixedWSLVolume(current) {
		return "", errors.New("所选磁盘不存在或不是本机固定磁盘")
	}
	for _, part := range strings.Split(path[3:], "\\") {
		if part == "" {
			continue
		}
		child := filepath.Join(current, part)
		ptr, err := windows.UTF16PtrFromString(child)
		if err != nil {
			return "", err
		}
		attr, err := windows.GetFileAttributes(ptr)
		if errors.Is(err, os.ErrNotExist) {
			break
		}
		if err != nil {
			return "", errors.New("无法检查 WSL 目录，请确认路径及访问权限")
		}
		if attr&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return "", errors.New("WSL 目录不能经过链接、挂载点或重定向目录")
		}
		if attr&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
			return "", errors.New("WSL 目录与已有文件冲突")
		}
		current = child
	}
	return current, nil
}

func wslDirIdentity(path string) (string, error) {
	nearest, err := inspectWSLDirectory(path)
	if err != nil || !strings.EqualFold(path, nearest) {
		return "", errors.New("WSL 安装目录不存在或无法验证")
	}
	ptr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	h, err := windows.CreateFile(ptr, windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return "", errors.New("无法读取 WSL 目录身份")
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(h, &info) != nil || info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return "", errors.New("WSL 目录身份无效")
	}
	return fmt.Sprintf("%x:%x:%x", info.VolumeSerialNumber, info.FileIndexHigh, info.FileIndexLow), nil
}

// Query only the verified installation volume. A missing distribution can
// be restored on its recorded volume. Never substitute the current global
// default, the location of Lee.exe or the virtual filesystem capacity.
func (r *Runtime) resourceHostDisk(sb *Sandbox) (string, *int64) {
	if r == nil || r.wslStore == nil && r.wslRegistrationsFn == nil {
		return "", nil
	}
	all, err := r.registrations()
	if err != nil {
		return "", nil
	}
	entry, registered, err := wslRegistrationFor(all, sb)
	if err != nil {
		return "", nil
	}
	p, bound, err := r.storedWSLPlacement(sb.ID)
	if err != nil {
		return "", nil
	}
	if registered {
		p, err = checkWSLRegistration(sb, p, bound, entry, all)
		if err != nil {
			return "", nil
		}
	}
	return resourceHostDiskAt(sb, p)
}

func resourceHostDiskAt(sb *Sandbox, p wslPlacement) (string, *int64) {
	if p.Root == "" {
		return "", nil
	}
	dir, err := inspectWSLDirectory(wslInstanceDir(p.Root, sb.ID))
	if err != nil {
		return "", nil
	}
	path, err := windows.UTF16PtrFromString(dir)
	var available uint64
	if err != nil || windows.GetDiskFreeSpaceEx(path, &available, nil, nil) != nil {
		return "", nil
	}
	mb := int64(available >> 20)
	return filepath.VolumeName(dir), &mb
}

func probeWSLRoot(path string) (uint64, error) {
	if len(utf16.Encode([]rune(wslInstanceDir(path, "sbx_0123456789abcdef")+"\\ext4.vhdx"))) >= windows.MAX_PATH {
		return 0, errors.New("WSL 安装路径过长，请选择更短的目录")
	}
	nearest, err := inspectWSLDirectory(path)
	if err != nil {
		return 0, err
	}
	ptr, err := windows.UTF16PtrFromString(nearest)
	if err != nil {
		return 0, err
	}
	var available uint64
	if err := windows.GetDiskFreeSpaceEx(ptr, &available, nil, nil); err != nil {
		return 0, errors.New("无法读取所选磁盘的可用空间")
	}
	attrs, err := windows.GetFileAttributes(ptr)
	if err != nil || attrs&(windows.FILE_ATTRIBUTE_COMPRESSED|windows.FILE_ATTRIBUTE_ENCRYPTED) != 0 {
		return available, errors.New("请选择未压缩且未加密的普通目录以便创建 WSL 虚拟磁盘")
	}
	const fileAddSubdirectory = 0x0004 // FILE_ADD_SUBDIRECTORY for a directory handle.
	h, err := windows.CreateFile(ptr, fileAddSubdirectory, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return available, errors.New("当前用户不能在此位置创建子目录")
	}
	windows.CloseHandle(h)
	return available, nil
}
