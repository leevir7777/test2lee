package managedproxy

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsRecordedCoreLongAndShortPaths(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "Lee test proxy executable.exe")
	if err := os.WriteFile(path, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	record := windowsCoreRecord{Executable: path, Created: 123}
	if sameCore(record, path, 124) || sameCore(record, "relative.exe", 123) || !sameCore(record, path, 123) {
		t.Fatal("creation time or absolute path check")
	}
	other := filepath.Join(dir, "another-name.exe")
	if err := os.Link(path, other); err != nil {
		t.Fatal(err)
	}
	if sameCore(record, other, 123) {
		t.Fatal("unexpected hard link accepted")
	}
	input, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	var buf [32768]uint16
	n, err := windows.GetShortPathName(input, &buf[0], uint32(len(buf)))
	if err != nil || n == 0 || n >= uint32(len(buf)) {
		t.Skip("no short path support")
	}
	short := windows.UTF16ToString(buf[:n])
	full, err := filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatal(err)
	}
	record.Executable = full
	if short == full {
		t.Skip("8.3 disabled on this volume")
	}
	if !sameCore(record, short, 123) || sameCore(record, short, 124) {
		t.Fatal("short image matching")
	}
	record.Executable = short
	if !sameCore(record, full, 123) || sameCore(record, other, 123) {
		t.Fatal("short record matching")
	}
}
