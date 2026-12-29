package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf16"

	"golang.org/x/sys/windows/registry"
)

var (
	errIntegration         = errors.New("Lee Sandbox registration or shortcut unavailable or changed")
	errPriorInstall        = fmt.Errorf("cannot read the registered installation: %w", errIntegration)
	errRegistration        = fmt.Errorf("registration does not match the previous installation: %w", errIntegration)
	errShortcut            = fmt.Errorf("shortcut or ownership record changed: %w", errIntegration)
	errTemplate            = fmt.Errorf("cannot prepare shortcut templates: %w", errIntegration)
	errIntegrationRecovery = errors.New("system integration changed during setup; not all settings could be restored")
	errWritten             = errors.New("write completed but final confirmation failed")
	errPath                = errors.New("user PATH unavailable, changed or too long")
)

type setting struct {
	kind   uint32 // zero denotes absence, distinct from an empty REG_SZ
	text   string
	number uint32
}

const (
	linkKind = 100
	pathKey  = "Path"
)

func str(s string) setting { return setting{kind: registry.SZ, text: s} }
func flag(b bool) setting {
	var n uint32
	if b {
		n = 1
	}
	return setting{kind: registry.DWORD, number: n}
}
func (v setting) digest() setting {
	if v.kind == 0 {
		return setting{}
	}
	return str(fmt.Sprintf("%x", sha256.Sum256([]byte(v.text))))
}

type shellState interface {
	read(string) (setting, error)
	replace(string, setting, setting) error
}

type change struct {
	name          string
	before, after setting
}

func integrationProblem(name string) error {
	if name == pathKey {
		return errPath
	}
	for _, shortcut := range shortcutNames {
		if name == shortcut || name == "LeeLink"+shortcut {
			return errShortcut
		}
	}
	return errIntegration
}

// Only undo entries that still contain our write. Restore independent entries
// even if another application has changed one of them in the meantime.
func integrate(state shellState, plan []change, files func(func() error) error) error {
	var applied []change
	ready := func() error {
		for _, c := range plan {
			problem := integrationProblem(c.name)
			current, err := state.read(c.name)
			if err != nil || current != c.before {
				return errors.Join(problem, err)
			}
			if c.before == c.after {
				continue
			}
			err = state.replace(c.name, c.before, c.after)
			after, check := state.read(c.name)
			// A failed create may mean someone else wrote identical bytes.
			// Never infer ownership merely from equality after a failed call.
			if err == nil || errors.Is(err, errWritten) {
				applied = append(applied, c)
			}
			if err != nil || check != nil || after != c.after {
				return errors.Join(problem, err, check)
			}
		}
		// Recheck all ownership and path observations, including unchanged
		// values, immediately before committing the file operation.
		for _, c := range plan {
			if v, err := state.read(c.name); err != nil || v != c.after {
				return errors.Join(integrationProblem(c.name), err)
			}
		}
		return nil
	}
	err := files(ready)
	if err == nil {
		return nil
	}
	for i := len(applied) - 1; i >= 0; i-- {
		c := applied[i]
		now, e := state.read(c.name)
		if e == nil && now == c.before {
			continue
		}
		if e == nil && now == c.after {
			e = state.replace(c.name, c.after, c.before)
			now, check := state.read(c.name)
			if check == nil && now == c.before {
				continue
			}
			e = errors.Join(e, check)
		}
		err = errors.Join(err, errIntegrationRecovery, e)
	}
	return err
}

type setup struct {
	dir, version, previous, priorVersion, plugin, running string
	uninstall, desktop, path, chinese                     bool
	cleanPrevious, writeReceipt                           bool
}

var registrationNames = []string{"DisplayName", "DisplayVersion", "Publisher", "InstallLocation", "UninstallString", "QuietUninstallString", "DisplayIcon", "NoModify", "NoRepair", "DesktopShortcut", "AddToPath"}
var shortcutNames = []string{"Desktop", "Menu", "RemoveEN", "RemoveZH"}

func registration(dir, version string, desktop, path bool) map[string]setting {
	cmd := "\"" + filepath.Join(dir, uninstaller) + "\""
	return map[string]setting{
		"DisplayName": str("LeeSandbox"), "DisplayVersion": str(version), "Publisher": str("LeeSandbox contributors"),
		"InstallLocation": str(dir), "UninstallString": str(cmd), "QuietUninstallString": str(cmd + " /S"),
		"DisplayIcon": str(filepath.Join(dir, "LeeSandbox.exe") + ",0"), "NoModify": flag(true), "NoRepair": flag(true),
		"DesktopShortcut": flag(desktop), "AddToPath": flag(path),
	}
}

// Keep unrelated entries and REG_EXPAND_SZ tokens byte-for-byte. A duplicate,
// quoted or recased path is not proof that setup owns the user's entry.
func pathChange(v setting, previous, dir string, owned, requested bool) (setting, bool, error) {
	if v.kind != 0 && v.kind != registry.SZ && v.kind != registry.EXPAND_SZ {
		return v, false, errPath
	}
	parts := strings.Split(v.text, ";")
	if v.text == "" {
		parts = nil
	}
	unchanged := requested && previous == dir
	retain := false
	if owned && previous != "" {
		for i := len(parts) - 1; i >= 0; i-- {
			if parts[i] == previous {
				if unchanged {
					retain = true
				} else {
					parts = append(parts[:i], parts[i+1:]...)
				}
				break
			}
		}
		if unchanged && !retain {
			// A user removed or changed the original PATH entry after install.
			requested = false
		}
	}
	if requested && !retain {
		for _, p := range parts {
			if strings.EqualFold(strings.TrimRight(strings.Trim(strings.TrimSpace(p), "\""), "\\"), dir) {
				requested = false
				break
			}
		}
		if requested {
			parts = append(parts, dir)
		}
	}
	v.text = strings.Join(parts, ";")
	if len(utf16.Encode([]rune(v.text)))+1 > 32767 {
		return v, false, errPath
	}
	if v.kind == 0 && v.text != "" {
		v.kind = registry.EXPAND_SZ
	}
	return v, requested, nil
}

// Hash receipts apply only to installer-created links. Preserve unfamiliar
// files and older links with no receipt. Never adopt them on a later upgrade.
func (s setup) plan(state shellState, templates map[string]setting) ([]change, bool, error) {
	old := map[string]setting{}
	for _, name := range registrationNames {
		v, err := state.read(name)
		if err != nil {
			return nil, false, errors.Join(errIntegration, err)
		}
		old[name] = v
	}
	if old["InstallLocation"].text != s.previous || (s.uninstall && !strings.EqualFold(s.previous, s.dir)) {
		return nil, false, errRegistration
	}
	desktop := old["DesktopShortcut"] == flag(true)
	owned := old["AddToPath"] == flag(true)
	prior := registration(s.previous, s.priorVersion, desktop, owned)
	for _, name := range registrationNames {
		v := old[name]
		if v.kind == 0 {
			continue
		}
		if s.previous == "" || v != prior[name] {
			return nil, false, errRegistration
		}
	}
	var plan []change
	created, err := state.read("LeeCreatedPath")
	if err != nil || created.kind != 0 && (created != flag(true) || !owned) {
		return nil, false, errors.Join(errIntegration, err)
	}
	if owned || s.path {
		v, err := state.read(pathKey)
		if err != nil {
			return nil, false, errors.Join(errPath, err)
		}
		newPath, isOwner, err := pathChange(v, s.previous, s.dir, owned, s.path && !s.uninstall)
		if err != nil {
			return nil, false, err
		}
		ownerReceipt := setting{}
		if isOwner && (v.kind == 0 || created == flag(true)) {
			ownerReceipt = flag(true)
		}
		if created == flag(true) && v.kind == registry.EXPAND_SZ && v.text == s.previous && newPath.text == "" {
			newPath = setting{}
		}
		plan = append(plan, change{pathKey, v, newPath}, change{"LeeCreatedPath", created, ownerReceipt})
		s.path = isOwner
	}
	preserved := false
	// In-place replacement keeps both executable paths stable. Require the
	// original product, version and uninstaller records as well as the exact
	// registered directory before retaining links in place.
	inPlace := !s.uninstall && s.previous != "" && s.previous == s.dir && s.priorVersion != "" &&
		old["DisplayName"] == prior["DisplayName"] && old["DisplayVersion"] == prior["DisplayVersion"] &&
		old["UninstallString"] == prior["UninstallString"]
	for _, name := range shortcutNames {
		key := "LeeLink" + name
		receipt, err := state.read(key)
		if err != nil {
			return nil, false, errors.Join(errShortcut, err)
		}
		link, err := state.read(name)
		if err != nil {
			return nil, false, errors.Join(errShortcut, err)
		}
		if receipt.kind != 0 && (s.previous == "" || receipt.kind != registry.SZ || len(receipt.text) != 64) {
			return nil, false, errShortcut
		}
		want := setting{}
		if !s.uninstall {
			if name == "Menu" || (name == "Desktop" && s.desktop) {
				want = templates["app"]
			}
			if name == "RemoveEN" && !s.chinese || name == "RemoveZH" && s.chinese {
				want = templates["remove"]
			}
		}
		edited := link.kind != 0 && link.digest() != receipt
		if inPlace && receipt.kind != 0 && link.kind != 0 && (want.kind != 0 || edited) {
			// Explorer may update .lnk metadata after first use. Never
			// rewrite or adopt a changed link, even if its target looks
			// familiar. Keep the original receipt so a later uninstall
			// can only remove byte-for-byte installer-owned shortcuts.
			preserved = preserved || edited
			plan = append(plan, change{key, receipt, receipt})
			continue
		}
		if edited {
			preserved = true
			if name == "Desktop" {
				s.desktop = false
			}
			// Do not silently discard or replace an externally edited receipt.
			if receipt.kind != 0 && !s.uninstall {
				return nil, false, errShortcut
			}
			plan = append(plan, change{key, receipt, setting{}})
			continue
		}
		plan = append(plan, change{name, link, want}, change{key, receipt, want.digest()})
	}
	next := registration(s.dir, s.version, s.desktop, s.path)
	if s.uninstall {
		next = nil
	}
	for _, name := range registrationNames {
		plan = append(plan, change{name, old[name], next[name]})
	}
	return plan, preserved, nil
}

func (s setup) execute(state shellState, templates map[string]setting, rename func(string, string) error, mark func(*os.File, bool) error) (string, bool, error) {
	if !s.uninstall && (templates["app"].kind != linkKind || templates["remove"].kind != linkKind) {
		return "", false, errTemplate
	}
	plan, preserved, err := s.plan(state, templates)
	if err != nil {
		return "", false, err
	}
	src := filepath.Join(s.plugin, "payload")
	var files map[string]entry
	if !s.uninstall {
		files, err = inspect(src, s.version, true)
		if err != nil {
			return "", false, err
		}
	}
	var cleanup *previousCleanup
	if s.cleanPrevious || s.writeReceipt || s.uninstall {
		before, err := state.read(releaseReceipt)
		// An unfamiliar registry value must not be adopted or overwritten.
		if err == nil && validReceipt(before) {
			var after setting
			if !s.uninstall {
				after = receiptFor(files)
				if s.cleanPrevious {
					cleanup = s.prepareCleanup(plan, before)
				}
			}
			plan = append(plan, change{releaseReceipt, before, after})
		}
	}
	var backup string
	err = integrate(state, plan, func(ready func() error) error {
		if s.uninstall {
			return removePrepared(s.dir, s.running, mark, ready)
		}
		var e error
		backup, e = publishPrepared(src, s.dir, s.version, files, rename, ready, cleanup)
		return e
	})
	// Cleanup is best effort. A retained copy must never roll back an
	// already committed registration or installation.
	if err == nil && backup != "" && cleanup != nil && cleanup.discard(backup, s, files, state, plan, mark) {
		backup = ""
	}
	return backup, preserved, err
}
