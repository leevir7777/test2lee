//go:build windows

package sbx

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWSLHold49SharingViolation(t *testing.T) {
	for _, name := range []string{"pid", "owner"} {
		t.Run(name, func(t *testing.T) {
			sb := NewSandbox("temporary-stop")
			r := &Runtime{Paths: Paths{Local: t.TempDir()}, stopFn: func(*Sandbox) error { return nil }}
			if err := os.MkdirAll(filepath.Dir(r.holdPIDPath(sb)), 0700); err != nil {
				t.Fatal(err)
			}
			if err := r.publishHoldSession(sb, os.Getpid()); err != nil {
				t.Fatal(err)
			}
			path := r.holdPIDPath(sb)
			if name == "owner" {
				path = r.holdOwnerPath(sb)
			}
			ptr, err := windows.UTF16PtrFromString(path)
			if err != nil {
				t.Fatal(err)
			}
			h, err := windows.CreateFile(ptr, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
			if err != nil {
				t.Fatal(err)
			}
			original := readFile(r.holdOwnerPath(sb))
			stopErr := r.Stop(sb)
			if err := windows.CloseHandle(h); err != nil {
				t.Fatal(err)
			}
			if !errors.Is(stopErr, windows.ERROR_SHARING_VIOLATION) {
				t.Errorf("failed deletion not reported: %v", stopErr)
			}
			if readFile(r.holdOwnerPath(sb)) != original {
				t.Fatal("owner lost after sharing violation")
			}
			if _, err := os.Lstat(r.holdPIDPath(sb)); (err == nil) != (name == "pid") {
				t.Fatal("incorrect deletion order")
			}
			r.stopFn = nil
			r.runningFn = func(string) (bool, error) { return false, nil }
			if err := r.Stop(sb); err != nil {
				t.Fatal(err)
			}
			for _, p := range []string{r.holdOwnerPath(sb), r.holdPIDPath(sb)} {
				if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("stopped retry did not finish cleanup")
				}
			}
		})
	}
}
