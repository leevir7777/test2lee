package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"time"

	"golang.org/x/sys/windows"
)

// FILE_STREAM_INFO reports the unnamed data stream as "::$DATA". An NTFS
// directory with no streams returns EOF. Reject additional streams, oversized
// replies and unavailable information instead of deleting user metadata.
func noNamedStreams(f *os.File, dir bool) bool {
	var data [256]byte
	err := windows.GetFileInformationByHandleEx(windows.Handle(f.Fd()), windows.FileStreamInfo, &data[0], uint32(len(data)))
	if dir {
		return errors.Is(err, windows.ERROR_HANDLE_EOF) || err == nil && binary.LittleEndian.Uint64(data[:8]) == 0
	}
	return err == nil && binary.LittleEndian.Uint32(data[:4]) == 0 &&
		binary.LittleEndian.Uint32(data[4:8]) == 14 && string(data[24:38]) == ":\x00:\x00$\x00D\x00A\x00T\x00A\x00"
}

func noDirectoryStreams(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	return noNamedStreams(f, true)
}

func matchesHandle(f *os.File, want entry) bool {
	sum := sha256.New()
	n, err := io.Copy(sum, io.LimitReader(f, want.Size+1))
	return err == nil && n == want.Size && hex.EncodeToString(sum.Sum(nil)) == want.SHA256
}

// FileDispositionInfo takes effect when the last handle closes. Cancellation
// and Close can fail; neither a crash nor a failing volume is transactional.
var errRemovalIncomplete = errors.New("removal could not be confirmed; reinstall before retrying")

func disposition(f *os.File, remove bool) error {
	var flag byte
	if remove {
		flag = 1
	}
	return windows.SetFileInformationByHandle(windows.Handle(f.Fd()), windows.FileDispositionInfo, &flag, 1)
}

func removalHandle(path string, id fs.FileInfo, dir bool) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	var share uint32
	flags := uint32(windows.FILE_FLAG_OPEN_REPARSE_POINT)
	if dir {
		flags |= windows.FILE_FLAG_BACKUP_SEMANTICS
		share = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ|windows.DELETE, share, nil, windows.OPEN_EXISTING, flags, 0)
	if err != nil {
		return nil, errors.Join(errBusy, err)
	}
	f := os.NewFile(uintptr(h), path)
	cur, err := f.Stat()
	var info windows.ByHandleFileInformation
	if err != nil || !ordinary(cur) || !os.SameFile(id, cur) || cur.IsDir() != dir ||
		!dir && (!cur.Mode().IsRegular() || windows.GetFileInformationByHandle(h, &info) != nil || info.NumberOfLinks != 1) {
		_ = f.Close()
		return nil, errConflict
	}
	return f, nil
}

// A newly created or renamed object may still be held briefly without
// FILE_SHARE_DELETE. Retry acquiring that same object only. Do not retry
// disposition, weaken ownership checks or use a pathname-based delete.
func cleanupHandle(path string, id fs.FileInfo, dir bool) (*os.File, error) {
	for delay := 20 * time.Millisecond; ; delay *= 2 {
		f, err := removalHandle(path, id, dir)
		if delay > 320*time.Millisecond || !errors.Is(err, windows.ERROR_SHARING_VIOLATION) && !errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
			return f, err
		}
		time.Sleep(delay)
	}
}

// Only attempt to remove an empty directory after all program files have
// disappeared. An occupied, changed or nonempty directory stays in place.
func removeEmptyOwnedDir(path string, id fs.FileInfo) {
	f, err := cleanupHandle(path, id, true)
	if err != nil {
		return
	}
	defer f.Close()
	if noNamedStreams(f, true) {
		_ = disposition(f, true) // Windows refuses a nonempty directory.
	}
}

// Verify the active release against its own manifests, since an in-app
// update can retain the original uninstaller. The uninstaller is generated
// after packaging; compare it with NSIS's running copy instead.
func removeInstalled(dir, runningUninstaller string, mark func(*os.File, bool) error) error {
	return removePrepared(dir, runningUninstaller, mark, nil)
}

func removePrepared(dir, runningUninstaller string, mark func(*os.File, bool) error, ready func() error) error {
	have, err := inventory(dir)
	if err != nil || !have[uninstaller] || runningUninstaller != filepath.Clean(runningUninstaller) ||
		checkDir(filepath.Dir(runningUninstaller)) != nil || !filepath.IsLocal(filepath.Base(runningUninstaller)) {
		return errConflict
	}
	if err := checkClosed(dir, have); err != nil {
		return err
	}
	ids := map[string]fs.FileInfo{}
	for _, name := range append(slices.Sorted(maps.Keys(have)), ".", "runtime-assets") {
		ids[name], err = identity(filepath.Join(dir, name))
		if err != nil {
			return err
		}
	}
	expected, err := inspect(dir, "", true)
	if err != nil {
		return err
	}
	copyInfo, err := os.Lstat(runningUninstaller)
	if err != nil || !ordinary(copyInfo) || !copyInfo.Mode().IsRegular() || copyInfo.Size() != expected[uninstaller].Size ||
		os.SameFile(ids[uninstaller], copyInfo) {
		return errConflict
	}
	same, err := fileEntry(filepath.Dir(runningUninstaller), filepath.Base(runningUninstaller))
	if err != nil || same.Size != expected[uninstaller].Size || same.SHA256 != expected[uninstaller].SHA256 {
		return errConflict
	}
	return removeVerified(dir, ids, expected, mark, ready, false)
}

// Callers establish ownership independently. Recheck identities and content
// under exclusive handles before deleting any file in the verified set.
func removeVerified(dir string, ids map[string]fs.FileInfo, expected map[string]entry, mark func(*os.File, bool) error, ready func() error, checkStreams bool) error {
	assets := filepath.Join(dir, "runtime-assets")
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	runtimeRoot, err := root.OpenRoot("runtime-assets")
	if err != nil {
		return err
	}
	defer runtimeRoot.Close()
	if checkDir(assets) != nil || !stillSame(dir, ids["."]) || !stillSame(assets, ids["runtime-assets"]) {
		return errConflict
	}
	// Hold all handles exclusively through verification AND marking. A late
	// lock or edit on even the last file must leave every file untouched.
	var held []*os.File
	closeAll := func() (result error) {
		for _, f := range held {
			if err := f.Close(); err != nil {
				result = errors.Join(result, err)
			}
		}
		held = nil
		return result
	}
	defer closeAll()
	open := removalHandle
	if checkStreams {
		open = cleanupHandle
	}
	for _, name := range slices.Sorted(maps.Keys(expected)) {
		want := expected[name]
		if ids[name] == nil {
			return errConflict
		}
		f, err := open(filepath.Join(dir, name), ids[name], false)
		if err != nil {
			return err
		}
		held = append(held, f)
		if checkStreams && !noNamedStreams(f, false) {
			return errConflict
		}
		if !matchesHandle(f, want) {
			return errConflict
		}
	}
	if ready != nil {
		if err := ready(); err != nil {
			return err
		}
	}
	for i, f := range held {
		if err := mark(f, true); err != nil {
			var undo error
			for _, pending := range held[:i] {
				undo = errors.Join(undo, mark(pending, false))
			}
			undo = errors.Join(undo, closeAll())
			now, check := inspect(dir, "", true)
			if undo != nil || check != nil || !maps.Equal(now, expected) {
				return errors.Join(errRemovalIncomplete, err, undo, check)
			}
			return err
		}
	}
	if err := closeAll(); err != nil {
		return errors.Join(errRemovalIncomplete, err)
	}
	for name := range expected {
		if _, err := root.Lstat(name); !errors.Is(err, fs.ErrNotExist) {
			return errRemovalIncomplete
		}
	}
	_ = runtimeRoot.Close()
	_ = root.Close()
	removeEmptyOwnedDir(assets, ids["runtime-assets"])
	removeEmptyOwnedDir(dir, ids["."])
	return nil
}
