package sbx

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	cliNetworkServiceName = "LeeSandboxNetwork"
	cliNetworkServiceArg  = "__lee-network-service"
	cliNetworkFolderName  = "LeeSandboxNetwork"
	cliNetworkBinaryName  = "LeeSandboxNetwork.exe"
	cliNetworkBindingName = "binding.json"
	cliNetworkPipe        = "\\\\.\\pipe\\LeeSandbox.Network.v1"
	cliNetworkInstallArg  = "__lee-network-install"
	cliNetworkRemoveArg   = "__lee-network-remove"
)

type cliNetworkBinding struct{ SID, Workbench, Digest string }

var errNetworkBinding = errors.New("未能核实网络服务与当前账户、工作台版本和安装目录的绑定")

func cliNetworkServiceDir() (string, error) {
	parent, e := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, windows.KF_FLAG_DONT_VERIFY)
	if e != nil || !filepath.IsAbs(parent) || len(filepath.VolumeName(parent)) != 2 || filepath.Clean(parent) != parent {
		return "", errNetworkBinding
	}
	return filepath.Join(parent, cliNetworkFolderName), nil
}

func (b cliNetworkBinding) valid() bool {
	sid, e := windows.StringToSid(b.SID)
	if e != nil || sid == nil || !sid.IsValid() || sid.String() != b.SID || !strings.HasPrefix(b.SID, "S-1-5-21-") && !strings.HasPrefix(b.SID, "S-1-12-1-") {
		return false
	}
	h, err := hex.DecodeString(b.Digest)
	return err == nil && len(h) == sha256.Size && hex.EncodeToString(h) == b.Digest && cliInspectorLocalPath(b.Workbench) && strings.EqualFold(filepath.Base(b.Workbench), "LeeSandbox.exe")
}

// Never supply a user-controlled path, hash or SID from the HTTP API.
func cliCurrentNetworkBinding() (cliNetworkBinding, error) {
	p, e := cliPeerIdentityOf(windows.CurrentProcess())
	if e != nil || p.session == 0 || !strings.EqualFold(filepath.Base(p.exe), "LeeSandbox.exe") {
		return cliNetworkBinding{}, errNetworkBinding
	}
	f, e := os.Open(p.exe)
	if e != nil {
		return cliNetworkBinding{}, errNetworkBinding
	}
	defer f.Close()
	hash := sha256.New()
	n, e := io.Copy(hash, io.LimitReader(f, 256<<20))
	if e != nil || n == 0 || n >= 256<<20 {
		return cliNetworkBinding{}, errNetworkBinding
	}
	b := cliNetworkBinding{SID: p.sid, Workbench: p.exe, Digest: hex.EncodeToString(hash.Sum(nil))}
	if !b.valid() {
		return cliNetworkBinding{}, errNetworkBinding
	}
	return b, nil
}

func cliPinWorkbench(b cliNetworkBinding) *os.File {
	if !b.valid() {
		return nil
	}
	return cliPinNetworkImage(b.Workbench, b.Digest)
}

func cliPinNetworkImage(path, digest string) *os.File {
	if !cliInspectorLocalPath(path) {
		return nil
	}
	info, e := os.Lstat(path)
	if e != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() >= 256<<20 {
		return nil
	}
	return cliInspectorImage(path, path, cliInspectorAsset{filepath.Base(path), digest, info.Size()})
}

// Only the SCM service in the protected Program Files folder may supply
// this machine's authorization. The user profile holds no approval flag.
func cliReadNetworkBinding() (cliNetworkBinding, error) {
	dir, e := cliNetworkServiceDir()
	if e != nil || !cliNetworkDirTrusted(dir) {
		return cliNetworkBinding{}, errNetworkBinding
	}
	path := filepath.Join(dir, cliNetworkBindingName)
	bin := filepath.Join(dir, cliNetworkBinaryName)
	if !cliNetworkFileTrusted(path) || !cliNetworkFileTrusted(bin) {
		return cliNetworkBinding{}, errNetworkBinding
	}
	f, e := os.Open(path)
	if e != nil {
		return cliNetworkBinding{}, errNetworkBinding
	}
	defer f.Close()
	raw, e := io.ReadAll(io.LimitReader(f, 16385))
	var b cliNetworkBinding
	if e != nil || len(raw) > 16384 || json.Unmarshal(raw, &b) != nil || !b.valid() {
		return cliNetworkBinding{}, errNetworkBinding
	}
	return b, nil
}

func cliSCMStatus() (svc.Status, error) {
	manager, e := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if e != nil {
		return svc.Status{}, e
	}
	defer windows.CloseServiceHandle(manager)
	name, _ := windows.UTF16PtrFromString(cliNetworkServiceName)
	h, e := windows.OpenService(manager, name, windows.SERVICE_QUERY_STATUS)
	if e != nil {
		return svc.Status{}, e
	}
	defer windows.CloseServiceHandle(h)
	s := mgr.Service{Name: cliNetworkServiceName, Handle: h}
	return s.Query()
}

func cliBindingStatus(stored, active cliNetworkBinding, running bool) cliServiceStatus {
	if !stored.valid() || !active.valid() {
		return cliServiceUnavailable()
	}
	if stored.SID != active.SID || !strings.EqualFold(stored.Workbench, active.Workbench) {
		return cliServiceStatus{true, "other", "网络服务属于另一账户或安装目录，请从原工作台管理。"}
	}
	if stored.Digest != active.Digest || !running {
		return cliServiceStatus{true, "stale", "版本已变化或服务未运行，请更新网络服务。"}
	}
	return cliServiceStatus{true, "ready", "已授权当前安装自动检查并修复 WSL 代理入口。"}
}

func cliServiceUnavailable() cliServiceStatus {
	return cliServiceStatus{true, "unavailable", "无法核实 Windows 服务状态，请检查权限或联系管理员。"}
}

func cliNetworkStatus() cliServiceStatus {
	status, e := cliSCMStatus()
	if errors.Is(e, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		dir, err := cliNetworkServiceDir()
		if err != nil {
			return cliServiceUnavailable()
		}
		if _, err = os.Lstat(dir); os.IsNotExist(err) {
			return cliServiceStatus{true, "absent", "未安装网络服务，仍可使用单次授权修复。"}
		}
	} else if e != nil {
		return cliServiceUnavailable()
	}
	b, e := cliReadNetworkBinding()
	if e != nil {
		return cliServiceUnavailable()
	}
	active, e := cliCurrentNetworkBinding()
	if e != nil {
		return cliServiceUnavailable()
	}
	return cliBindingStatus(b, active, status.State == svc.Running && status.ProcessId != 0)
}
