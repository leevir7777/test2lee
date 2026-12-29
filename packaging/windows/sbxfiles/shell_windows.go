package main

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf16"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// External input never supplies a registry key, value name or link filename.
type windowsShell struct {
	root                 registry.Key
	product, environment string
	links                map[string]string
}

func newShell(scope, testRoot string) (windowsShell, error) {
	w := windowsShell{root: registry.CURRENT_USER, product: "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\LeeSandbox", environment: "Environment"}
	var desktop, menu string
	if scope == "user" && testRoot == "-" {
		var err error
		desktop, err = windows.KnownFolderPath(windows.FOLDERID_Desktop, 0)
		if err != nil {
			return w, err
		}
		menu, err = windows.KnownFolderPath(windows.FOLDERID_Programs, 0)
		if err != nil {
			return w, err
		}
	} else {
		id, ok := strings.CutPrefix(scope, "test-")
		if !ok || id == "" || !filepath.IsLocal(id) || strings.ContainsAny(id, "/\\:") || checkDir(testRoot) != nil {
			return w, errConflict
		}
		base := "Software\\LeeSandboxTests\\" + id
		w.product, w.environment = base+"\\Uninstall", base+"\\Environment"
		desktop, menu = filepath.Join(testRoot, "desktop"), filepath.Join(testRoot, "menu")
	}
	menu = filepath.Join(menu, "LeeSandbox")
	w.links = map[string]string{
		"Desktop":  filepath.Join(desktop, "LeeSandbox.lnk"),
		"Menu":     filepath.Join(menu, "LeeSandbox.lnk"),
		"RemoveEN": filepath.Join(menu, "Uninstall LeeSandbox.lnk"),
		"RemoveZH": filepath.Join(menu, "卸载 LeeSandbox.lnk"),
	}
	return w, nil
}

func (w windowsShell) key(name string) (string, error) {
	if name == pathKey {
		return w.environment, nil
	}
	if name == releaseReceipt || name == "LeeCreatedPath" || slices.Contains(registrationNames, name) || strings.HasPrefix(name, "LeeLink") && slices.Contains(shortcutNames, strings.TrimPrefix(name, "LeeLink")) {
		return w.product, nil
	}
	return "", errIntegration
}

func (w windowsShell) read(name string) (setting, error) {
	if path, ok := w.links[name]; ok {
		return readShortcut(path)
	}
	key, err := w.key(name)
	if err != nil {
		return setting{}, err
	}
	k, err := registry.OpenKey(w.root, key, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return setting{}, nil
	}
	if err != nil {
		return setting{}, err
	}
	defer k.Close()
	size, kind, err := k.GetValue(name, nil)
	if errors.Is(err, registry.ErrNotExist) {
		return setting{}, nil
	}
	if err != nil || size > 65536 {
		return setting{}, errIntegration
	}
	switch kind {
	case registry.DWORD:
		n, t, err := k.GetIntegerValue(name)
		if err == nil && t == kind && size == 4 && n <= 1 {
			return flag(n == 1), nil
		}
	case registry.SZ, registry.EXPAND_SZ:
		value, t, err := k.GetStringValue(name)
		if err == nil && t == kind && 2*(len(utf16.Encode([]rune(value)))+1) == size {
			return setting{kind: kind, text: value}, nil
		}
	}
	return setting{}, errIntegration
}

func (w windowsShell) replace(name string, before, after setting) error {
	if path, ok := w.links[name]; ok {
		return replaceShortcut(path, before, after)
	}
	key, err := w.key(name)
	if err != nil {
		return err
	}
	k, _, err := registry.CreateKey(w.root, key, registry.SET_VALUE|registry.QUERY_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if now, err := w.read(name); err != nil || now != before {
		return errIntegration
	}
	switch after.kind {
	case 0:
		return k.DeleteValue(name)
	case registry.SZ:
		return k.SetStringValue(name, after.text)
	case registry.EXPAND_SZ:
		return k.SetExpandStringValue(name, after.text)
	case registry.DWORD:
		return k.SetDWordValue(name, after.number)
	}
	return errIntegration
}

func readShortcut(path string) (setting, error) {
	if checkDir(filepath.Dir(path)) != nil {
		return setting{}, errConflict
	}
	st, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return setting{}, nil
	}
	if err != nil || !ordinary(st) || !st.Mode().IsRegular() || st.Size() > 1<<20 {
		return setting{}, errConflict
	}
	f, err := os.Open(path)
	if err != nil {
		return setting{}, err
	}
	defer f.Close()
	return shortcutBytes(f)
}

func shortcutBytes(f *os.File) (setting, error) {
	raw, err := io.ReadAll(io.LimitReader(f, 1<<20+1))
	if err != nil || len(raw) > 1<<20 {
		return setting{}, errIntegration
	}
	return setting{kind: linkKind, text: string(raw)}, nil
}

// Check and edit only the same exclusive handle. A late lock, link, hard
// link or external edit must never turn into a pathname-based deletion.
func replaceShortcut(path string, before, after setting) error {
	dir := filepath.Dir(path)
	if checkDir(dir) != nil {
		return errConflict
	}
	create := before.kind == 0
	mode := uint32(windows.OPEN_EXISTING)
	if create {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return err
		}
		mode = windows.CREATE_NEW
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	if checkDir(dir) != nil {
		return errConflict
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE|windows.DELETE, 0, nil, mode, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(h), path)
	defer f.Close()
	var info windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(h, &info) != nil || info.NumberOfLinks != 1 ||
		info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
		return errConflict
	}
	if !create {
		if old, err := shortcutBytes(f); err != nil || old != before {
			return errIntegration
		}
	}
	write := func(v setting) error {
		if v.kind == 0 {
			return disposition(f, true)
		}
		if _, err := f.WriteAt([]byte(v.text), 0); err != nil {
			return err
		}
		if err := f.Truncate(int64(len(v.text))); err != nil {
			return err
		}
		return f.Sync()
	}
	if err := write(after); err != nil {
		if undo := write(before); undo != nil {
			return errors.Join(errIntegrationRecovery, err, undo)
		}
		return err
	}
	if err := f.Close(); err != nil {
		return errors.Join(errWritten, err)
	}
	return nil
}

func runSetup(args []string) error {
	// Nine-argument installers retain their original backup policy.
	writeReceipt := len(args) == 10
	cleanPrevious := false
	if writeReceipt {
		if args[0] != "install" || args[9] != "0" && args[9] != "1" {
			return errConflict
		}
		cleanPrevious = args[9] == "1"
		args = args[:9]
	}
	if len(args) != 9 || (args[0] != "install" && args[0] != "uninstall") ||
		!strings.HasPrefix(args[3], "=") || args[2] == "" || checkDir(args[1]) != nil ||
		(args[4] != "0" && args[4] != "1") || (args[5] != "0" && args[5] != "1") ||
		(args[0] == "install" && args[6] != "zh" && args[6] != "en") ||
		(args[0] == "uninstall" && (args[4] != "0" || args[5] != "0" || !filepath.IsAbs(args[6]))) {
		return errConflict
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	s := setup{dir: args[1], version: args[2], previous: args[3][1:], plugin: filepath.Dir(exe),
		writeReceipt: writeReceipt, cleanPrevious: cleanPrevious,
		desktop: args[4] == "1", path: args[5] == "1", chinese: args[6] == "zh", uninstall: args[0] == "uninstall"}
	if s.previous != "" {
		have, err := inventory(s.previous)
		if err != nil {
			// A stale registration and an unsafe program tree require
			// different guidance. Reject either before opening the shell.
			if errors.Is(err, fs.ErrNotExist) || errors.Is(err, fs.ErrPermission) {
				return errPriorInstall
			}
			return errConflict
		}
		metadata := "build-info.json"
		if !have[metadata] {
			metadata = assetManifest
		}
		var prior buildInfo
		if readJSON(s.previous, metadata, &prior) != nil || prior.Version == "" {
			return errPriorInstall
		}
		s.priorVersion = prior.Version
	}
	state, err := newShell(args[7], args[8])
	if err != nil {
		return errors.Join(errIntegration, err)
	}
	templates := map[string]setting{}
	if s.uninstall {
		s.running = args[6]
	} else {
		for _, name := range []string{"app", "remove"} {
			v, e := readShortcut(filepath.Join(s.plugin, name+".lnk"))
			if e != nil || len(v.text) < 76 || !strings.HasPrefix(v.text, "L\x00\x00\x00\x01\x14\x02\x00") {
				return errTemplate
			}
			templates[name] = v
		}
	}
	backup, preserved, err := s.execute(state, templates, move, disposition)
	if backup != "" {
		recordBackup(s.plugin, backup)
	}
	if err == nil && preserved {
		f, e := os.OpenFile(filepath.Join(s.plugin, "preserved-links"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e == nil {
			_ = f.Close()
		}
	}
	return err
}
