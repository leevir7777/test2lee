package main

import (
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows/registry"
)

type simulatedShell struct {
	values        map[string]setting
	before, after func(string) error
}

func (m *simulatedShell) read(name string) (setting, error) { return m.values[name], nil }
func (m *simulatedShell) replace(name string, before, after setting) error {
	if m.before != nil {
		if err := m.before(name); err != nil {
			return err
		}
	}
	if before != m.values[name] {
		return errors.New("changed")
	}
	if after.kind == 0 {
		delete(m.values, name)
	} else {
		m.values[name] = after
	}
	if m.after != nil {
		if err := m.after(name); err != nil {
			return errors.Join(errWritten, err)
		}
	}
	return nil
}

func TestSbxInstaller38UnownedWrite(t *testing.T) {
	s, m, templates := setup38(t)
	start := maps.Clone(m.values)
	start["Menu"] = templates["app"]
	m.before = func(name string) error {
		if name == "Menu" {
			m.values[name] = templates["app"]
			return errors.New("another writer created this entry")
		}
		return nil
	}
	if _, _, err := s.execute(m, templates, move, disposition); err == nil || !maps.Equal(start, m.values) {
		t.Fatalf("removed other writer's newly created entry: %v", err)
	}
}

func TestSbxInstaller38AbsentPath(t *testing.T) {
	for _, scenario := range []string{"absent", "empty", "user-removed", "user-added"} {
		t.Run(scenario, func(t *testing.T) {
			s, m, templates := setup38(t)
			delete(m.values, pathKey)
			if scenario == "empty" {
				m.values[pathKey] = str("")
			}
			want := maps.Clone(m.values)
			apply38(t, s, m, templates)
			if scenario == "user-removed" {
				delete(m.values, pathKey)
				again := s
				again.previous, again.priorVersion = s.dir, s.version
				apply38(t, again, m, templates)
				if m.values[pathKey].kind != 0 || m.values["AddToPath"] != flag(false) {
					t.Fatal("recreated user-deleted PATH")
				}
			}
			if scenario == "user-added" {
				m.values[pathKey] = str("user-entry;" + s.dir)
				want[pathKey] = str("user-entry")
			}
			apply38(t, uninstall38(s), m, templates)
			if !maps.Equal(want, m.values) {
				t.Fatal("PATH not restored")
			}
		})
	}
}

func setup38(t *testing.T) (setup, *simulatedShell, map[string]setting) {
	t.Helper()
	base := t.TempDir()
	s := setup{plugin: filepath.Join(base, "plugin"), dir: filepath.Join(base, "程序 Lee"), version: "first", desktop: true, path: true}
	fixture(t, filepath.Join(s.plugin, "payload"), s.version, false)
	s.running = filepath.Join(s.plugin, "payload", uninstaller)
	return s, &simulatedShell{values: map[string]setting{
		pathKey:              {kind: registry.EXPAND_SZ, text: "%USERPROFILE%\\tools;;C:\\Other;"},
		"OtherPublisherData": str("keep"),
	}}, map[string]setting{"app": {kind: linkKind, text: "synthetic link bytes"}, "remove": {kind: linkKind, text: "synthetic remove link"}}
}
func apply38(t *testing.T, s setup, m *simulatedShell, templates map[string]setting) {
	t.Helper()
	if _, _, err := s.execute(m, templates, move, disposition); err != nil {
		t.Fatal(err)
	}
}
func uninstall38(s setup) setup {
	s.uninstall, s.desktop, s.path = true, false, false
	s.previous, s.priorVersion = s.dir, s.version
	return s
}

func TestSbxInstaller38IntegrationRetry(t *testing.T) {
	for _, op := range []string{"install", "uninstall"} {
		for _, key := range []string{pathKey, "Desktop", "Menu", "RemoveEN", "DisplayName", "InstallLocation", "AddToPath"} {
			for _, timing := range []string{"before", "after"} {
				t.Run(op+"/"+key+"/"+timing, func(t *testing.T) {
					s, m, templates := setup38(t)
					initial := maps.Clone(m.values)
					if op == "uninstall" {
						apply38(t, s, m, templates)
						s = uninstall38(s)
					}
					baseline := maps.Clone(m.values)
					failure := errors.New("simulated integration write failure")
					hit := false
					failOnce := func(name string) error {
						if !hit && name == key {
							hit = true
							return failure
						}
						return nil
					}
					if timing == "before" {
						m.before = failOnce
					} else {
						m.after = failOnce
					}
					backup, _, err := s.execute(m, templates, move, disposition)
					if !hit || !errors.Is(err, failure) || errors.Is(err, errIntegrationRecovery) || backup != "" || !maps.Equal(baseline, m.values) {
						t.Fatalf("failure was not safely reversed: hit=%v err=%v", hit, err)
					}
					if op == "uninstall" {
						if _, err := inspect(s.dir, s.version, true); err != nil {
							t.Fatal("original program no longer retryable", err)
						}
					} else if _, err := os.Stat(s.dir); !errors.Is(err, fs.ErrNotExist) {
						t.Fatal("program published after error")
					}
					apply38(t, s, m, templates)
					if op == "install" {
						apply38(t, uninstall38(s), m, templates)
					}
					if !maps.Equal(initial, m.values) {
						t.Fatal("lost PATH type, original values or unknown data")
					}
					if _, err := os.Stat(s.dir); !errors.Is(err, fs.ErrNotExist) {
						t.Fatal("retry did not remove program")
					}
				})
			}
		}
	}
}

func TestSbxInstaller38IntegrationCommitFaults(t *testing.T) {
	s, m, templates := setup38(t)
	apply38(t, s, m, templates)
	old := maps.Clone(m.values)
	next := s
	next.previous, next.priorVersion = s.dir, s.version
	next.version, next.desktop, next.path, next.chinese = "second", false, false, true
	next.plugin = filepath.Join(filepath.Dir(s.plugin), "next-plugin")
	fixture(t, filepath.Join(next.plugin, "payload"), next.version, true)
	fault := errors.New("fault after applying integration changes")
	failSwap := func(from, to string) error {
		if filepath.Base(from) == "next" {
			return fault
		}
		return move(from, to)
	}
	if _, _, err := next.execute(m, templates, failSwap, disposition); !errors.Is(err, fault) || !maps.Equal(old, m.values) {
		t.Fatalf("failed upgrade changed installation state: %v", err)
	}
	if _, err := inspect(s.dir, s.version, true); err != nil {
		t.Fatal(err)
	}
	var late *os.File
	m.after = func(name string) error {
		if name == "DisplayVersion" && late == nil {
			var e error
			late, e = os.Open(filepath.Join(s.dir, "sandbox.exe"))
			if e != nil {
				t.Fatal(e)
			}
		}
		return nil
	}
	_, _, err := next.execute(m, templates, move, disposition)
	if late == nil {
		t.Fatal("did not reach registration")
	}
	_ = late.Close()
	m.after = nil
	if !errors.Is(err, errBusy) || !maps.Equal(old, m.values) {
		t.Fatalf("late program lock not recovered: %v", err)
	}
	count := 0
	failMark := func(f *os.File, mark bool) error {
		if mark {
			count++
			if count == 4 {
				return fault
			}
		}
		return disposition(f, mark)
	}
	if _, _, err := uninstall38(s).execute(m, templates, move, failMark); !errors.Is(err, fault) || !maps.Equal(old, m.values) {
		t.Fatalf("failed removal changed installation state: %v", err)
	}
	if _, err := inspect(s.dir, s.version, true); err != nil {
		t.Fatal(err)
	}
	apply38(t, next, m, templates)
	if m.values["DisplayVersion"] != str("second") || m.values["RemoveZH"] != templates["remove"] || m.values["RemoveEN"].kind != 0 || m.values["Desktop"].kind != 0 || strings.Contains(m.values[pathKey].text, s.dir) {
		t.Fatal("retry did not commit version, locale, PATH and shortcut changes")
	}
}

func TestSbxInstaller38RetainsConcurrentEdits(t *testing.T) {
	for _, key := range []string{pathKey, "Menu", "UninstallString"} {
		t.Run(key, func(t *testing.T) {
			s, m, templates := setup38(t)
			prior := maps.Clone(m.values)
			other := str("concurrent user change")
			prior[key] = other
			m.before = func(name string) error {
				if name == "AddToPath" {
					m.values[key] = other
					return errors.New("simulated registration failure")
				}
				return nil
			}
			_, _, err := s.execute(m, templates, move, disposition)
			if !errors.Is(err, errIntegrationRecovery) || !maps.Equal(prior, m.values) {
				t.Fatalf("overwrote a concurrent change or failed to report: %v", err)
			}
		})
	}
}

func TestSbxInstaller60InPlaceEditedLinks(t *testing.T) {
	for _, name := range shortcutNames {
		t.Run(name, func(t *testing.T) {
			s, m, templates := setup38(t)
			s.chinese = name == "RemoveZH"
			apply38(t, s, m, templates)
			original := m.values["LeeLink"+name]
			if original.kind == 0 {
				t.Fatal("expected a receipt")
			}
			edited := setting{kind: linkKind, text: "changed after install"}
			m.values[name] = edited
			old := maps.Clone(m.values)
			next := s
			next.previous, next.priorVersion = s.dir, s.version
			next.version = "new"
			next.plugin = filepath.Join(filepath.Dir(s.plugin), "newinstaller")
			fixture(t, filepath.Join(next.plugin, "payload"), next.version, true)
			next.running = filepath.Join(next.plugin, "payload", uninstaller)
			newTemplates := map[string]setting{"app": {kind: linkKind, text: "new app template"}, "remove": {kind: linkKind, text: "new remove template"}}
			m.before = func(key string) error {
				if integrationProblem(key) == errShortcut {
					return errors.New("upgrade attempted a shortcut write")
				}
				return nil
			}
			fault := errors.New("injected directory swap failure")
			_, _, err := next.execute(m, newTemplates, func(from, to string) error {
				if filepath.Base(from) == "next" {
					return fault
				}
				return move(from, to)
			}, disposition)
			if !errors.Is(err, fault) || !maps.Equal(old, m.values) {
				t.Fatalf("rollback: %v", err)
			}
			if _, err := inspect(s.dir, s.version, true); err != nil {
				t.Fatal("prior version not restored", err)
			}
			backup, kept, err := next.execute(m, newTemplates, move, disposition)
			if err != nil || !kept || backup == "" {
				t.Fatalf("upgrade failed: %v", err)
			}
			if _, err := inspect(backup, s.version, true); err != nil {
				t.Fatal("backup lost", err)
			}
			if _, err := inspect(next.dir, next.version, true); err != nil {
				t.Fatal("upgrade invalid", err)
			}
			old["DisplayVersion"] = str(next.version)
			if !maps.Equal(old, m.values) || m.values["LeeLink"+name] != original {
				t.Fatal("unexpected registry or shortcut change")
			}
			m.before = nil
			apply38(t, uninstall38(next), m, nil)
			if m.values[name] != edited || m.values["LeeLink"+name].kind != 0 {
				t.Fatal("adopted user edit or left receipt")
			}
		})
	}
}

func TestSbxInstaller60InPlaceMissingAndInvalid(t *testing.T) {
	s, m, templates := setup38(t)
	apply38(t, s, m, templates)
	s.previous, s.priorVersion = s.dir, s.version
	// An explicitly requested shortcut can still be repaired if missing.
	delete(m.values, "Menu")
	apply38(t, s, m, templates)
	if m.values["Menu"] != templates["app"] {
		t.Fatal("missing shortcut was not restored")
	}
	m.values["LeeLinkDesktop"] = str("broken")
	before := maps.Clone(m.values)
	if _, _, err := s.execute(m, templates, move, disposition); !errors.Is(err, errShortcut) || !maps.Equal(before, m.values) {
		t.Fatalf("malformed receipt not rejected: %v", err)
	}
}

func TestSbxInstaller38PreservesOthers(t *testing.T) {
	s, m, templates := setup38(t)
	m.values[pathKey] = str("C:\\Other;\"" + strings.ToUpper(s.dir) + "\\\"")
	m.values["Desktop"] = setting{kind: linkKind, text: "unrelated shortcut"}
	start := maps.Clone(m.values)
	_, preserved, err := s.execute(m, templates, move, disposition)
	if err != nil || !preserved || m.values["AddToPath"] != flag(false) || m.values["DesktopShortcut"] != flag(false) {
		t.Fatalf("ownership conflict: %v", err)
	}
	un := uninstall38(s)
	m.values["Menu"] = setting{kind: linkKind, text: "user replaced shortcut"}
	start["Menu"] = m.values["Menu"]
	changed := maps.Clone(m.values)
	reinstall := s
	reinstall.previous, reinstall.priorVersion = s.dir, s.version
	if backup, kept, err := reinstall.execute(m, templates, move, disposition); err != nil || backup == "" || !kept || !maps.Equal(changed, m.values) {
		t.Fatalf("same-folder repair must preserve the modified menu and its original receipt: %v", err)
	}
	relocated := reinstall
	relocated.dir = filepath.Join(filepath.Dir(s.dir), "other")
	if _, _, err := relocated.execute(m, templates, move, disposition); !errors.Is(err, errShortcut) || !maps.Equal(changed, m.values) {
		t.Fatal("changed shortcut did not block a move to a different folder")
	}
	for _, key := range []string{"DisplayName", "InstallLocation", "UninstallString", "DisplayIcon", "Publisher", "NoRepair", "DisplayVersion"} {
		original := m.values[key]
		m.values[key] = str("modified externally")
		changed := maps.Clone(m.values)
		for _, req := range []setup{un, reinstall} {
			if _, _, err := req.execute(m, templates, move, disposition); !errors.Is(err, errRegistration) || !maps.Equal(changed, m.values) {
				t.Fatalf("user registration changed: %s", key)
			}
		}
		m.values[key] = original
	}
	apply38(t, un, m, templates)
	if !maps.Equal(start, m.values) {
		t.Fatal("unowned or edited shortcut, PATH or other registration lost")
	}
}

func TestSbxInstaller38BoundedFiles(t *testing.T) {
	// Inert .fixture files exercise native IO without creating Windows shortcuts.
	base := t.TempDir()
	path := filepath.Join(base, "entry.fixture")
	first := setting{kind: linkKind, text: "first placeholder"}
	last := setting{kind: linkKind, text: "new"}
	if err := replaceShortcut(path, setting{}, first); err != nil {
		t.Fatal(err)
	}
	if err := replaceShortcut(path, first, last); err != nil {
		t.Fatal(err)
	}
	if err := replaceShortcut(path, first, setting{}); err == nil {
		t.Fatal("file replaced by somebody else was deleted")
	}
	assertData(t, base, "entry.fixture", last.text)
	if err := replaceShortcut(path, last, setting{}); err != nil {
		t.Fatal(err)
	}
	if err := replaceShortcut(path, setting{}, first); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(path, filepath.Join(base, "other.fixture")); err != nil {
		t.Fatal(err)
	}
	if err := replaceShortcut(path, first, last); err == nil {
		t.Fatal("hard link changed")
	}
	assertData(t, base, "other.fixture", first.text)
	test, err := newShell("test-owned", base)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := test.key("Unexpected"); err == nil {
		t.Fatal("unknown registry field accepted")
	}
	if _, err := newShell("test-..\\Other", base); err == nil {
		t.Fatal("unsafe test id accepted")
	}
	if _, _, err := pathChange(str(strings.Repeat("a", 32766)), "", base, false, true); !errors.Is(err, errPath) {
		t.Fatal("oversized PATH accepted")
	}
}
