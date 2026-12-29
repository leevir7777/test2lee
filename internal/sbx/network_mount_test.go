package sbx

import "testing"

func TestNormalizeGuestMountPathRejectsSystemTargets(t *testing.T) {
	ok := []string{"/workspace/project", "/home/lee/work", "/tmp/x", "/data/input"}
	for _, in := range ok {
		if got, err := normalizeGuestMountPath(in); err != nil || got != in {
			t.Errorf("normalizeGuestMountPath(%q) = %q, %v", in, got, err)
		}
	}
	bad := []string{"/", "/workspace", "/home", "/etc", "/etc/passwd", "/mnt", "/mnt/c/Users", "/usr/lib", "/root/x", "/proc/1", "relative/path", "/workspace/../etc"}
	for _, in := range bad {
		if got, err := normalizeGuestMountPath(in); err == nil {
			t.Errorf("normalizeGuestMountPath(%q) accepted as %q", in, got)
		}
	}
}

func TestValidateHostMountPathRejectsDriveRootAndWindows(t *testing.T) {
	winRoot := `C:\Windows`
	if err := validateHostMountPathCheck(`C:\`); err == nil {
		t.Error("drive root must be rejected")
	}
	if err := validateHostMountPathCheck(winRoot); err == nil {
		t.Error("Windows directory must be rejected")
	}
	if got, err := validateHostMountPath(`C:\Users\lee\project`); err != nil || got == "" {
		t.Errorf("user project rejected: %q, %v", got, err)
	}
}

func validateHostMountPathCheck(p string) error {
	_, err := validateHostMountPath(p)
	return err
}
