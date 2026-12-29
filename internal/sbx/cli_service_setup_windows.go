package sbx

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// These are explicit, protected DACLs on the directory and each file. Do
// not stage in a user's TEMP or grant the approving user ownership.
const cliServiceSDDL = "O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;BU)"
const cliServiceDisplay = "Lee Sandbox WSL Network"
const cliServiceDescription = "Lee Sandbox · 仅为已授权的工作台核对和修复 WSL 沙箱代理入口。"

var errNetworkOwnership = errors.New("无法核实网络服务的程序、授权账户或安装目录，未接管已有服务")

func cliServiceACL(sd *windows.SECURITY_DESCRIPTOR, parent bool) bool {
	if sd == nil || !sd.IsValid() {
		return false
	}
	// Program Files itself is normally owned by TrustedInstaller.
	privileged := func(sid *windows.SID) bool {
		return sid.IsWellKnown(windows.WinLocalSystemSid) || sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) ||
			parent && sid.String() == "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !privileged(owner) {
		return false
	}
	flags, _, err := sd.Control()
	if err != nil || flags&windows.SE_DACL_PROTECTED == 0 {
		return false
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil || acl.AceCount == 0 {
		return false
	}
	const rx = windows.FILE_GENERIC_READ | windows.FILE_GENERIC_EXECUTE
	var system, admins, users bool
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(acl, i, &ace) != nil || ace == nil || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return false
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if parent {
			if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE == 0 && !privileged(sid) && ace.Mask&^rx != 0 {
				return false
			}
			continue
		}
		if ace.Header.AceFlags != 0 {
			return false
		}
		switch {
		case sid.IsWellKnown(windows.WinLocalSystemSid) && ace.Mask == 0x1f01ff:
			system = true
		case sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) && ace.Mask == 0x1f01ff:
			admins = true
		case sid.IsWellKnown(windows.WinBuiltinUsersSid) && ace.Mask == rx:
			users = true
		default:
			return false
		}
	}
	return parent || (acl.AceCount == 3 && admins && system && users)
}

func cliServiceObject(path string, dir, parent bool) bool {
	if !cliInspectorLocalPath(path) {
		return false
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false
	}
	h, err := windows.CreateFile(p, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(h, &info) != nil || info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		(info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0) != dir || !dir && info.NumberOfLinks != 1 {
		return false
	}
	buf := make([]uint16, 32768)
	n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
	if err != nil || n == 0 || int(n) >= len(buf) || !strings.EqualFold(windows.UTF16ToString(buf[:n]), `\\?\`+path) {
		return false
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	return err == nil && cliServiceACL(sd, parent)
}

func cliServiceParent(dir string) bool {
	root, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, windows.KF_FLAG_DONT_VERIFY)
	if err != nil || !cliInspectorLocalPath(root) || !strings.EqualFold(dir, filepath.Join(root, cliNetworkFolderName)) {
		return false
	}
	drive, err := windows.UTF16PtrFromString(root[:3])
	if err != nil || windows.GetDriveType(drive) != windows.DRIVE_FIXED {
		return false
	}
	// For a relocated Program Files, ancestors must also prevent ordinary
	// accounts from replacing the installed directory through a parent.
	for p := root; len(p) > 3; p = filepath.Dir(p) {
		if !cliServiceObject(p, true, true) {
			return false
		}
	}
	return len(root) > 3
}

func cliNetworkDirTrusted(dir string) bool {
	return cliServiceParent(dir) && cliServiceObject(dir, true, false)
}

func cliNetworkFileTrusted(path string) bool {
	name := filepath.Base(path)
	return (name == cliNetworkBinaryName || name == cliNetworkBindingName) && cliNetworkDirTrusted(filepath.Dir(path)) && cliServiceObject(path, false, false)
}

// Only the exact executable which received approval can be installed.
// Keep its file handle pinned through staging and recheck the staged digest.
func cliServiceStage(dir string, binding cliNetworkBinding) (string, error) {
	self, err := os.Executable()
	if err != nil || !strings.EqualFold(cliCorePath(self), binding.Workbench) || !strings.EqualFold(filepath.Base(binding.Workbench), "LeeSandbox.exe") {
		return "", errNetworkOwnership
	}
	source := cliPinWorkbench(binding)
	if source == nil {
		return "", errNetworkOwnership
	}
	defer source.Close()
	if _, err = source.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	raw, err := json.Marshal(binding)
	if err != nil {
		return "", err
	}
	sd, err := windows.SecurityDescriptorFromString(cliServiceSDDL)
	if err != nil {
		return "", err
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	stage := dir + ".stage-" + randomHex(12)
	ptr, err := windows.UTF16PtrFromString(stage)
	if err != nil {
		return "", err
	}
	if err = windows.CreateDirectory(ptr, sa); err != nil {
		return "", err
	}
	write := func(name string, src io.Reader) error {
		path := filepath.Join(stage, name)
		p, e := windows.UTF16PtrFromString(path)
		if e != nil {
			return e
		}
		h, e := windows.CreateFile(p, windows.GENERIC_WRITE, 0, sa, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
		if e != nil {
			return e
		}
		f := os.NewFile(uintptr(h), path)
		_, e = io.Copy(f, src)
		return errors.Join(e, f.Sync(), f.Close())
	}
	if !cliServiceObject(stage, true, false) {
		return "", errors.Join(errNetworkOwnership, os.Remove(stage))
	}
	if err = write(cliNetworkBinaryName, source); err == nil {
		err = write(cliNetworkBindingName, bytes.NewReader(raw))
	}
	if err != nil || !cliServiceFilesMatch(stage, binding, true) {
		return "", errors.Join(err, errNetworkOwnership, cliRemoveServiceFiles(stage))
	}
	return stage, nil
}

func cliServiceFilesMatch(dir string, want cliNetworkBinding, exact bool) bool {
	if !cliServiceObject(dir, true, false) {
		return false
	}
	exe, config := filepath.Join(dir, cliNetworkBinaryName), filepath.Join(dir, cliNetworkBindingName)
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 2 || !cliServiceObject(exe, false, false) || !cliServiceObject(config, false, false) {
		return false
	}
	f, err := os.Open(config)
	if err != nil {
		return false
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 16385))
	var got cliNetworkBinding
	if err != nil || len(raw) > 16384 || json.Unmarshal(raw, &got) != nil || !got.valid() || got.SID != want.SID || !strings.EqualFold(got.Workbench, want.Workbench) ||
		exact && got.Digest != want.Digest {
		return false
	}
	sum, _, err := hashFile(exe)
	return err == nil && sum == got.Digest
}

// No recursive deletion or wildcard. Only accept our newly created or
// previously identity-checked folder. Leave unexpected files untouched.
func cliRemoveServiceFiles(dir string) error {
	if !cliServiceObject(dir, true, false) {
		return errNetworkOwnership
	}
	for _, name := range []string{cliNetworkBinaryName, cliNetworkBindingName} {
		p := filepath.Join(dir, name)
		if _, e := os.Lstat(p); os.IsNotExist(e) {
			continue
		}
		if !cliServiceObject(p, false, false) {
			return errNetworkOwnership
		}
		if err := os.Remove(p); err != nil {
			return err
		}
	}
	return os.Remove(dir)
}

func cliServiceCreateConfig() mgr.Config {
	return mgr.Config{
		DisplayName: cliServiceDisplay, Description: cliServiceDescription,
		StartType: mgr.StartAutomatic, ErrorControl: mgr.ErrorNormal,
		ServiceType: windows.SERVICE_WIN32_OWN_PROCESS, ServiceStartName: "LocalSystem",
	}
}

func cliServiceOwnConfig(c mgr.Config, exe string) bool {
	return c.ServiceType == windows.SERVICE_WIN32_OWN_PROCESS && strings.EqualFold(c.ServiceStartName, "LocalSystem") &&
		c.DisplayName == cliServiceDisplay && c.Description == cliServiceDescription &&
		strings.EqualFold(c.BinaryPathName, windows.ComposeCommandLine([]string{exe, cliNetworkServiceArg}))
}

type cliServiceControl interface {
	Query() (svc.Status, error)
	Start(...string) error
	Control(svc.Cmd) (svc.Status, error)
}

func cliServiceTransition(s cliServiceControl, run bool) error {
	want := svc.Stopped
	if run {
		want = svc.Running
	}
	issued := false
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(150 * time.Millisecond) {
		st, err := s.Query()
		if err != nil {
			return err
		}
		if st.State == want {
			return nil
		}
		if st.State == svc.StopPending || st.State == svc.StartPending {
			continue
		}
		if issued || (st.State != svc.Running && st.State != svc.Stopped) {
			return fmt.Errorf("网络服务状态异常（%d，Windows %d）", st.State, st.Win32ExitCode)
		}
		if run {
			err = s.Start()
		} else {
			_, err = s.Control(svc.Stop)
		}
		if err != nil {
			return err
		}
		issued = true
	}
	return errors.New("等待网络服务状态更新超时")
}

func cliInstallNetworkService() error   { return cliChangeService(true) }
func cliUninstallNetworkService() error { return cliChangeService(false) }

func cliChangeService(install bool) error {
	if !isElevated() {
		return windows.ERROR_ELEVATION_REQUIRED
	}
	name, err := windows.UTF16PtrFromString(`Global\LeeSandboxNetwork-Setup`)
	if err != nil {
		return err
	}
	lock, err := windows.CreateMutex(nil, false, name)
	if lock != 0 {
		defer windows.CloseHandle(lock)
	}
	if err != nil {
		return err
	}
	binding, err := cliCurrentNetworkBinding()
	if err != nil {
		return err
	}
	dir, err := cliNetworkServiceDir()
	if err != nil || !cliServiceParent(dir) {
		return errNetworkOwnership
	}
	exe := filepath.Join(dir, cliNetworkBinaryName)
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(cliNetworkServiceName)
	running := false
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		if _, e := os.Lstat(dir); !os.IsNotExist(e) {
			return errNetworkOwnership
		}
		if !install {
			return nil
		}
	} else if err != nil {
		return err
	} else {
		defer s.Close()
		config, e := s.Config()
		if e != nil || !cliServiceOwnConfig(config, exe) || !cliServiceFilesMatch(dir, binding, false) {
			return errNetworkOwnership
		}
		st, e := s.Query()
		if e != nil {
			return e
		}
		if st.State != svc.Stopped && st.State != svc.Running {
			return errors.New("网络服务正在切换状态，请稍后重试")
		}
		running = st.State == svc.Running
		if !install {
			if err = cliServiceTransition(s, false); err != nil {
				return err
			}
			retired := dir + ".retired-" + randomHex(12)
			if err = cliMoveService(dir, retired); err == nil {
				if err = s.Delete(); err == nil {
					return cliRemoveServiceFiles(retired)
				}
				if undo := cliMoveService(retired, dir); undo != nil {
					return errors.Join(err, fmt.Errorf("未能恢复服务文件，保留副本 %s。%w", retired, undo))
				}
			}
			if running {
				return errors.Join(err, cliServiceTransition(s, true))
			}
			return err
		}
		if config.StartType != mgr.StartAutomatic {
			return errors.New("网络服务启动方式已被更改，请联系管理员")
		}
		if cliServiceFilesMatch(dir, binding, true) {
			return cliServiceTransition(s, true)
		}
	}
	stage, err := cliServiceStage(dir, binding)
	if err != nil {
		return err
	}
	if s != nil {
		if err = cliServiceTransition(s, false); err != nil {
			return errors.Join(err, cliRemoveServiceFiles(stage))
		}
	}
	start := func() error {
		if !cliServiceFilesMatch(dir, binding, true) {
			return errNetworkOwnership
		}
		if s != nil {
			return cliServiceTransition(s, true)
		}
		newSvc, e := m.CreateService(cliNetworkServiceName, exe, cliServiceCreateConfig(), cliNetworkServiceArg)
		if e != nil {
			return e
		}
		defer newSvc.Close()
		if e = cliServiceTransition(newSvc, true); e != nil {
			return errors.Join(e, cliServiceTransition(newSvc, false), newSvc.Delete())
		}
		return nil
	}
	return cliSwapService(dir, stage, s != nil, start, func() error {
		if s != nil {
			return cliServiceTransition(s, false)
		}
		return nil
	}, func() error {
		if running {
			return cliServiceTransition(s, true)
		}
		return nil
	}, cliRemoveServiceFiles)
}

// A same-volume, non-replacing rename publishes both files as one unit.
func cliMoveService(src, dst string) error {
	p, e := windows.UTF16PtrFromString(src)
	if e != nil {
		return e
	}
	q, e := windows.UTF16PtrFromString(dst)
	if e != nil {
		return e
	}
	// The image can remain mapped briefly after SCM reports Stopped.
	for attempt := 0; ; attempt++ {
		e = windows.MoveFile(p, q)
		if attempt >= 10 || (!errors.Is(e, windows.ERROR_SHARING_VIOLATION) && !errors.Is(e, windows.ERROR_ACCESS_DENIED)) {
			return e
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// Never remove the previous bundle unless its successor reached Running.
func cliSwapService(dir, stage string, updating bool, start, stop, restore func() error, clean func(string) error) error {
	backup := dir + ".previous-" + randomHex(12)
	if updating {
		if err := cliMoveService(dir, backup); err != nil {
			return errors.Join(err, restore(), clean(stage))
		}
	}
	undo := func() error {
		if !updating {
			return nil
		}
		if err := cliMoveService(backup, dir); err != nil {
			return fmt.Errorf("未能恢复旧网络服务，保留副本 %s。%w", backup, err)
		}
		return restore()
	}
	if err := cliMoveService(stage, dir); err != nil {
		return errors.Join(err, undo(), clean(stage))
	}
	if err := start(); err != nil {
		if e := stop(); e != nil {
			return errors.Join(err, e)
		}
		if e := cliMoveService(dir, stage); e != nil {
			return errors.Join(err, e)
		}
		return errors.Join(err, undo(), clean(stage))
	}
	if updating {
		if err := clean(backup); err != nil {
			return fmt.Errorf("新服务已启动，旧服务副本清理失败。%w", err)
		}
	}
	return nil
}
