package main

import (
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

const releaseReceipt = "LeeReleaseReceipt"

// The update manifest covers the payload (including the runtime manifest)
// but not NSIS's generated uninstaller. Record both digests in the same
// transaction as the uninstall registration, including on a first install.
func receiptFor(files map[string]entry) setting {
	return str(files[updateManifest].SHA256 + ":" + files[uninstaller].SHA256)
}

func validReceipt(v setting) bool {
	if v.kind == 0 {
		return true
	}
	first, second, _ := strings.Cut(v.text, ":")
	if v != str(v.text) || len(first) != 64 || len(second) != 64 {
		return false
	}
	_, a := hex.DecodeString(first)
	_, b := hex.DecodeString(second)
	return a == nil && b == nil
}

// Exact manifest and generated Uninstall.exe SHA-256 pairs from the published
// Windows amd64 setup packages predating receipts. A familiar filename, PE
// header or self-consistent manifest alone is insufficient to delete a copy.
func knownLegacyRelease(version string, files map[string]entry) bool {
	switch version {
	case "0.2.34-test.59":
		return files[updateManifest].SHA256 == "c953b2b6dceb517bb52b1d71097a5c47747ba90db9f8047a368acbf34e66bd17" &&
			files[uninstaller].SHA256 == "14657650fa02cfcbb8292ba90c000e316e22c97e3152060aa713ef3d99809f11"
	case "0.2.34-test.60":
		return files[updateManifest].SHA256 == "5e1aa237b3ede0d405d7435e57a9da38173c4445dd65e76f3caa1dcb032397cd" &&
			(files[uninstaller].SHA256 == "82293fcb1d700687664e2869af9e4d427fc8a5bac8ac72120e3d73ab07b5a74b" ||
				files[uninstaller].SHA256 == "f5c64a1b09f20f9b4cd0b41becc4d67712bfec7fec5afd0adde53b82a7d06c6f") // setup-fix1
	case "0.2.34-test.61":
		return files[updateManifest].SHA256 == "95797746881c44e560802c38fc53d7eca96d0e3fa1861062374b3d171579f0b6" &&
			files[uninstaller].SHA256 == "b0c5af7d1fe24513fcd900ee6bc772738ab2cddb96fe007546267534225c4190"
	case "0.2.34-test.62":
		return files[updateManifest].SHA256 == "cc3388dd046ad3e2620b2e7c89ff9d0719240ddbe2da93ede96e9e83e5ee978f" &&
			files[uninstaller].SHA256 == "7d487227a2ebfd94b66c50f7943a6a2ae4a6d88e52080988da31b98dbfec08de"
	}
	return false
}

type previousCleanup struct {
	ids                 map[string]fs.FileInfo
	files               map[string]entry
	workID, installedID fs.FileInfo
}

func (s setup) prepareCleanup(plan []change, receipt setting) *previousCleanup {
	if s.previous == "" || s.previous != s.dir || s.priorVersion == "" {
		return nil
	}
	// Use the same observations that integrate rechecks before writing.
	want := registration(s.dir, s.priorVersion, false, false)
	for _, c := range plan {
		switch c.name {
		case "DisplayName", "DisplayVersion", "Publisher", "InstallLocation", "UninstallString", "QuietUninstallString":
			if c.before != want[c.name] {
				return nil
			}
		}
	}
	have, err := inventory(s.dir)
	if err != nil {
		return nil
	}
	ids := map[string]fs.FileInfo{}
	for _, name := range []string{".", "runtime-assets"} {
		ids[name], err = identity(filepath.Join(s.dir, name))
		if err != nil {
			return nil
		}
	}
	for name := range have {
		ids[name], err = identity(filepath.Join(s.dir, name))
		if err != nil {
			return nil
		}
	}
	files, err := inspect(s.dir, s.priorVersion, true)
	if err != nil || receipt != receiptFor(files) && !(receipt.kind == 0 && knownLegacyRelease(s.priorVersion, files)) {
		return nil
	}
	return &previousCleanup{ids: ids, files: files}
}

func (p *previousCleanup) discard(backup string, s setup, files map[string]entry, state shellState, plan []change, mark func(*os.File, bool) error) bool {
	work := filepath.Dir(backup)
	if checkDir(work) != nil || !stillSame(work, p.workID) || !stillSame(backup, p.ids["."]) || checkStaged(s.dir, s.version, files) != nil {
		return false
	}
	// The only admissible work tree is this operation's own previous/ copy.
	// The exclusive handles in removeVerified recheck all hashes and file IDs.
	ready := func() error {
		if !stillSame(s.dir, p.installedID) || !stillSame(work, p.workID) {
			return errConflict
		}
		for _, dir := range []string{work, backup, filepath.Join(backup, "runtime-assets")} {
			if !noDirectoryStreams(dir) {
				return errConflict
			}
		}
		items, err := os.ReadDir(work)
		if err != nil || len(items) != 1 || items[0].Name() != "previous" {
			return errConflict
		}
		have, err := inventory(backup)
		if err != nil || len(have) != len(p.files) {
			return errConflict
		}
		for _, c := range plan {
			if v, err := state.read(c.name); err != nil || v != c.after {
				return errConflict
			}
		}
		return nil
	}
	if removeVerified(backup, p.ids, p.files, mark, ready, true) != nil {
		return false
	}
	if _, err := os.Lstat(backup); !errors.Is(err, fs.ErrNotExist) {
		return false
	}
	removeEmptyOwnedDir(work, p.workID)
	return true
}
