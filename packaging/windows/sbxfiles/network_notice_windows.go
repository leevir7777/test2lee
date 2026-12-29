package main

import (
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

// This is an advisory only. Never start the workbench or modify the service.
// An update can change the binary digest while leaving the same installation.
func networkNotice(dir string) bool {
	const name = "LeeSandboxNetwork"
	root, e := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, windows.KF_FLAG_DONT_VERIFY)
	if e != nil || checkDir(dir) != nil {
		return false
	}
	user, e := windows.GetCurrentProcessToken().GetTokenUser()
	if e != nil {
		return false
	}
	scm, e := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if e != nil {
		return false
	}
	defer windows.CloseServiceHandle(scm)
	p, _ := windows.UTF16PtrFromString(name)
	h, e := windows.OpenService(scm, p, windows.SERVICE_QUERY_CONFIG)
	if e != nil {
		return false
	}
	defer windows.CloseServiceHandle(h)
	config, e := (&mgr.Service{Name: name, Handle: h}).Config()
	svcDir := filepath.Join(root, name)
	cmd := windows.ComposeCommandLine([]string{filepath.Join(svcDir, name+".exe"), "__lee-network-service"})
	return e == nil && strings.EqualFold(config.BinaryPathName, cmd) && networkNoticeMatches(svcDir, dir, user.User.Sid.String())
}

func networkNoticeMatches(svcDir, dir, sid string) bool {
	const file = "binding.json"
	if checkDir(svcDir) != nil || sid == "" {
		return false
	}
	info, err := os.Lstat(filepath.Join(svcDir, file))
	if err != nil || !info.Mode().IsRegular() || !ordinary(info) || info.Size() > 16384 {
		return false
	}
	var binding struct{ SID, Workbench string }
	return readJSON(svcDir, file, &binding) == nil && binding.SID == sid &&
		strings.EqualFold(binding.Workbench, filepath.Join(dir, "LeeSandbox.exe"))
}
