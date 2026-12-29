//go:build darwin && arm64 && cgo

package sbx

import (
	"os/exec"
	"testing"
)

// Exercise Security.framework on a real same-user child without starting
// Claude or requiring any account, keychain access, or network connection.
func TestMacDesktopRuntimeIdentity(t *testing.T) {
	if macCheckRunning == nil {
		t.Fatal("no native identity check")
	}
	cmd := exec.Command("/bin/sleep", "15")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	pid := cmd.Process.Pid
	if !macCheckRunning(pid, "anchor apple") {
		t.Fatal("missing system code identity")
	}
	if macCheckRunning(pid, macDesktopRequirement) || macCheckRunning(pid, macDesktopPublisher) ||
		macCheckRunning(-1, macDesktopPublisher) || macCheckRunning(pid, "") {
		t.Fatal("unexpected desktop identity")
	}
}
